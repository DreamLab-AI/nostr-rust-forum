//! NIP-specific protocol handlers for the Nostr relay.
//!
//! - NIP-01: EVENT, REQ, CLOSE
//! - NIP-09: Deletion processing
//! - NIP-42: AUTH challenge/response
//! - NIP-45: COUNT
//! - Event validation.
//! - Trust-level gating (TL0-TL3) for event kinds.
//! - Zone enforcement on EVENT and REQ.
//! - F11 (PRD-010): Federated kind allowlist filtering for mesh peers.

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::feature_gate::DEVICE_KEYS_ENABLED_VAR;
use nostr_bbs_core::governance::{self, RiskTier, TaskProperties};
use nostr_bbs_core::ontology_governance;
use nostr_bbs_core::switches;
use nostr_bbs_core::{KIND_BAN, KIND_MUTE, KIND_REPORT_NIP56, KIND_UNBAN, KIND_UNMUTE};
use wasm_bindgen::JsValue;
use worker::*;

use crate::auth;
use crate::moderation;
use crate::trust::{self, LookupFailed, TrustLevel};
use crate::zone_config::ZoneConfig;

use super::broadcast::{count_answer, event_treatment, EventTreatment};
use super::calendar_projection;
use super::filter::{self, NostrFilter};
use super::membership::{judged_by_groups, Groups, Memberships};
use super::message_count::{Stop, CLOSED_TOPIC_ROWS, NEWEST_ROWS, NEWEST_ROWS_MOST};
use super::nip42::{self, AuthMode};
use super::panel_binding;
use super::readable::{Channels, Readable};
use super::receipts::{self, ReceiptOutcome, ReceiptStore};
use super::reference_lookup::{
    address_lookup, address_of, has_own_places, resolve, zone_and_venue, Answered, Limit, Person,
    Place, Placement, ReferencePage, Stored, ZoneRule,
};
use super::storage::{FilterReads, MessageCount};
use super::NostrRelayDO;
use super::{kanban_gate, kanban_zone};

use nostr_bbs_core::KIND_CALENDAR_RSVP;

// ---------------------------------------------------------------------------
// Security limits
// ---------------------------------------------------------------------------

const MAX_CONTENT_SIZE: usize = crate::nip11::MAX_CONTENT_LENGTH;
const MAX_REGISTRATION_CONTENT_SIZE: usize = 8 * 1024;
const MAX_TAG_COUNT: usize = 2000;
const MAX_TAG_VALUE_SIZE: usize = 1024;
const MAX_TIMESTAMP_DRIFT: u64 = nostr_bbs_core::event::MAX_CREATED_AT_DRIFT_SECS;
const MAX_SUBSCRIPTIONS: usize = nostr_bbs_core::event::MAX_SUBSCRIPTIONS_PER_CONNECTION;

/// NOTICE text for a frame longer than `max_message_length`.
pub(crate) const FRAME_TOO_LONG: &str = "invalid: message too long";

/// OK-false text for an event whose tags exceed [`crate::nip11::MAX_TAGS_SIZE`].
pub(crate) const TAGS_TOO_LARGE: &str = "invalid: tags too large";

/// Whether a frame of `len` bytes is refused unread.
pub(crate) fn frame_too_long(len: usize) -> bool {
    len > crate::nip11::MAX_MESSAGE_LENGTH
}

/// The bytes an event's tags cost to store and to read back: serialised
/// exactly as `save_event` writes the `tags` column.
///
/// The per-value and per-count tag limits do not bound this on their own: a
/// tag may carry any number of values, so 2000 tags of 1 KiB values was never
/// a ceiling. The frame is already bounded, so this allocation is too.
pub(crate) fn tags_size(event: &NostrEvent) -> usize {
    serde_json::to_string(&event.tags).map_or(usize::MAX, |s| s.len())
}

/// Whether an event is refused for the stored size of its tags.
pub(crate) fn tags_too_large(event: &NostrEvent) -> bool {
    tags_size(event) > crate::nip11::MAX_TAGS_SIZE
}

/// The most events a channel message (kind 42) names, that is its `e` tags. The
/// forum's own programs write three at most: the section, the topic, and the
/// post quoted or edited.
pub(crate) const MAX_EVENTS_NAMED: usize = 32;

/// OK-false text for a channel message with more than [`MAX_EVENTS_NAMED`] `e` tags.
pub(crate) const NAMES_TOO_MANY: &str = "invalid: a channel message names at most 32 events";

/// Whether a new event is refused for the number of events it names. One that is
/// stored already is not asked again.
pub(crate) fn names_too_many(event: &NostrEvent) -> bool {
    let named = event
        .tags
        .iter()
        .filter(|t| t.first().is_some_and(|name| name == "e"));
    event.kind == 42 && named.count() > MAX_EVENTS_NAMED
}

/// Whether a REQ must be refused for the per-session subscription cap. A REQ
/// reusing an id the session already holds REPLACES that subscription
/// (NIP-01), so the count does not grow and it must not be refused: a client
/// replaying its subscriptions after NIP-42 AUTH re-sends every id it holds,
/// and at a full session that replay was refused wholesale.
fn subscription_cap_reached(held: usize, replaces_existing: bool) -> bool {
    !replaces_existing && held >= MAX_SUBSCRIPTIONS
}

/// NIP-59: gift-wrap event kind. Signed by a fresh ephemeral key per message;
/// recipient-gated via the first `["p", <hex>]` tag rather than the author.
pub(crate) const GIFT_WRAP_KIND: u64 = 1059;

/// NIP-29: Admin-only group management/moderation kinds.
fn is_nip29_admin_kind(kind: u64) -> bool {
    (9000..=9020).contains(&kind) || (39000..=39002).contains(&kind)
}

/// Content kinds that bump the author's `posts_created` trust counter: kind-1
/// text, kind-9 chat, kind-7 reaction, kind-40 channel create, kind-42 channel
/// message and kind-1984 report. Pure so the scope is unit-testable.
pub fn counts_as_post(kind: u64) -> bool {
    matches!(kind, 1 | 7 | 9 | 40 | 42 | KIND_REPORT_NIP56)
}

/// Phase C (write side): whether an RSVP (kind 31925) is permitted to be written,
/// given the AUTHOR's resolved projection tier for the RSVP's TARGET event.
///
/// An RSVP attaches its author to a target event. If the author can only see that
/// target as free/busy (`FreeBusy`) or not at all (`Omit`), accepting the RSVP is a
/// privacy/integrity leak. Only a `Full` tier (which already covers admins/owners
/// via `project_tier`'s short-circuit) is write-permitted.
///
/// Pure predicate over the already-resolved tier so the gate decision is
/// unit-testable without a `worker::Env` / D1. The caller resolves the target
/// zone/venue from D1 and computes the tier via
/// [`calendar_projection::project_tier`].
pub fn rsvp_write_permitted(tier: &calendar_projection::Projection) -> bool {
    matches!(tier, calendar_projection::Projection::Full)
}

/// Phase C (write side): whether a zone-tagged calendar event (31922/31923) is
/// permitted to be written. A zone-tagged event requires the author to hold write
/// access to that zone; an untagged event is unscoped and always permitted here.
///
/// `has_write` is the already-resolved
/// [`trust::has_zone_write_access`](crate::trust::has_zone_write_access) result.
/// Pure predicate so the decision is unit-testable without a `worker::Env`.
pub fn calendar_write_permitted(zone: Option<&str>, has_write: bool) -> bool {
    match zone {
        Some(_) => has_write,
        None => true,
    }
}

/// The keys a sanction (suspension, silence, ban, mute) is checked against: the
/// raw signing key, plus its owner when that differs (a registered device key).
pub fn sanction_subjects<'a>(raw: &'a str, principal: &'a str) -> Vec<&'a str> {
    let mut subjects = vec![raw];
    if principal != raw {
        subjects.push(principal);
    }
    subjects
}

/// Whether a stored channel creator is any of `subjects`. `channel_creators`
/// records the RAW signing key (a device key for a channel made from a device),
/// older rows included, so the owner alone can never be enough.
pub fn creator_matches(creator: &str, subjects: &[&str]) -> bool {
    subjects.contains(&creator)
}

/// Whether the device-owner lookup is worth making for an event of `kind`:
/// never for gift wraps, whose author is a fresh one-time key.
pub fn needs_owner_lookup(kind: u64) -> bool {
    kind != GIFT_WRAP_KIND
}

/// NIP-59: extract the gift-wrap (kind-1059) RECIPIENT pubkey from the first
/// `["p", <hex>]` tag. Returns `None` when the event is not a gift wrap, or when
/// no non-empty `p` tag is present. The recipient — not the ephemeral author —
/// is the principal the membership gate is applied to.
///
/// Pure over the event so the routing decision is unit-testable without an
/// `is_whitelisted` D1 lookup / `worker::Env`.
pub fn gift_wrap_recipient(event: &NostrEvent) -> Option<String> {
    if event.kind != GIFT_WRAP_KIND {
        return None;
    }
    match filter::tag_value(event, "p") {
        Some(pk) if !pk.is_empty() => Some(pk),
        _ => None,
    }
}

/// Whether `event` may be shown to a session authenticated as `session_pubkey`.
///
/// Only kind-1059 gift wraps are restricted: a wrap is readable solely by its
/// recipient (`p` tag). The REQ/COUNT filter gate keys on the filter's `kinds`,
/// so a filter with no `kinds` (or an empty list) reaches wraps without ever
/// being seen as a wrap read; this per-event check closes that on the shared
/// read path, whatever the filter said. Every other kind passes unchanged
/// (zone and cohort rules are applied separately by `authorize_event`).
pub fn gift_wrap_readable_by(event: &NostrEvent, session_pubkey: Option<&str>) -> bool {
    if event.kind != GIFT_WRAP_KIND {
        return true;
    }
    match (gift_wrap_recipient(event), session_pubkey) {
        (Some(recipient), Some(viewer)) => recipient.eq_ignore_ascii_case(viewer),
        _ => false,
    }
}

/// [`gift_wrap_readable_by`] for a viewer holding several recipient keys
/// (Phase 2, set A: identity pubkey plus registered inbox keys). Same rule:
/// only the FIRST `p` is the recipient, matched case-insensitively.
pub fn gift_wrap_readable_by_any(event: &NostrEvent, viewer_keys: &[String]) -> bool {
    if event.kind != GIFT_WRAP_KIND {
        return true;
    }
    gift_wrap_recipient(event).is_some_and(|r| crate::recipient_keys::set_contains(viewer_keys, &r))
}

// ── ADR-2011: the effective escalation boundary ─────────────────────────────

/// Who resolved a case — a human, or a system actor acting on its behalf.
///
/// DDD §6 invariant 8: `system:whelk-gate` and its kind are not humans, and an
/// effective `High`/`Critical` case is not theirs to close (invariant 4). The
/// distinction is carried on the 31403's optional `decided_by` field, which a
/// reasoner stamps and a human client never does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolver {
    /// A human `did:nostr`, identified by the signing pubkey.
    Human(String),
    /// A named non-human actor, e.g. `system:whelk-gate`.
    System(String),
}

/// CLOSED reason for a question about a topic when the address has used up its
/// [`Allowance`](super::message_count::Allowance).
const FOLLOW_UPS_SPENT: &str =
    "rate-limited: too many questions about topics from this network; try again in a minute";

/// CLOSED reason for a COUNT the database could not answer: an `error:`
/// prefix, never a count that would read as "nothing here".
const COUNT_BUSY_REASON: &str = "error: the relay is busy and could not count; try again";

impl Resolver {
    pub(crate) fn is_human(&self) -> bool {
        matches!(self, Resolver::Human(_))
    }
}

/// Read the resolver from a signed 31403's content.
///
/// A response with no `decided_by`, or one naming the signer, is a human
/// decision — the overwhelmingly common case and the safe default, because the
/// 31403 admission gate has already established that the signer is an admin or
/// a delegated reviewer. A `decided_by` of the form `system:<actor>` marks the
/// outcome as machine-produced.
pub(crate) fn parse_resolver(content: &str, signer: &str) -> Resolver {
    let declared = serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("decided_by")
                .and_then(|d| d.as_str())
                .map(str::to_string)
        });
    match declared {
        Some(actor) if actor.starts_with("system:") => Resolver::System(actor),
        _ => Resolver::Human(signer.to_string()),
    }
}

/// DDD §6 invariant 4: an effective `High` or `Critical` case reaches `Decided`
/// only through a human 31403.
pub(crate) fn human_resolution_required(effective: RiskTier) -> bool {
    matches!(effective, RiskTier::High | RiskTier::Critical)
}

/// The action and human rationale carried by a signed 31403's content.
///
/// Parsed once, here, so the rationale gate and the projection cannot disagree
/// about what the event said. A malformed body yields `None` for the action,
/// which the gate treats as "not a gated outcome" — a body that does not parse
/// is rejected further down by `plan_action_response`, and refusing it here for
/// the wrong reason would tell the publisher something untrue.
pub(crate) fn response_action_and_reasoning(content: &str) -> (Option<String>, Option<String>) {
    let action = governance::broker::DecisionOutcome::from_response_content(content)
        .map(|o| o.action_str().to_string());
    let reasoning = serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("reasoning")
                .and_then(|r| r.as_str())
                .map(str::to_string)
        });
    (action, reasoning)
}

/// The outcome of the 31403 admission gate (P1-6 extended by FR6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseAdmission {
    /// The signer may decide this case.
    Admit,
    /// The signer is neither an admin nor a reviewer: decisions are not theirs.
    BlockedNotAuthorised,
    /// The signer holds the `reviewer` role but this case was never delegated
    /// to them. Reviewers are read-only except on cases an admin hands them.
    BlockedNotDelegated,
}

impl ResponseAdmission {
    pub fn is_admitted(self) -> bool {
        matches!(self, ResponseAdmission::Admit)
    }

    /// The relay `OK` message for a refusal.
    pub fn reason(self) -> &'static str {
        match self {
            ResponseAdmission::Admit => "",
            ResponseAdmission::BlockedNotAuthorised => {
                "blocked: admin-only governance action response"
            }
            ResponseAdmission::BlockedNotDelegated => {
                "blocked: case not delegated to this reviewer"
            }
        }
    }
}

/// `reason`, for which an event is refused, or that it can be tried again when
/// `reason` is that its author is no admin and that could not be looked up.
pub(crate) fn not_an_admin(flag: Result<bool, LookupFailed>, reason: &'static str) -> &'static str {
    let for_want_of_an_admin = [
        "blocked: admin-only group action",
        SEALED_ADMIN_ONLY,
        ResponseAdmission::BlockedNotAuthorised.reason(),
        ResponseAdmission::BlockedNotDelegated.reason(),
    ]
    .contains(&reason);
    match flag {
        Err(LookupFailed) if for_want_of_an_admin => nip42::LOOKUP_FAILED_REASON,
        _ => reason,
    }
}

/// Decide whether a kind-31403 may be admitted (FR6.2, DDD §6 invariant 6).
///
/// An admin may decide any case, as before. A `reviewer`-role pubkey may decide
/// **exactly** the cases an admin has delegated to it — the mechanism that lets
/// a junior reviewer do substantive review work without being handed the whole
/// surface. Everyone else is refused.
///
/// Pure so the gate is unit-testable without a `worker::Env`; the relay supplies
/// the three booleans from `broker_roles`, its admin list, and `case_delegations`.
pub fn response_admission(
    is_admin: bool,
    is_reviewer: bool,
    delegated_for_this_case: bool,
) -> ResponseAdmission {
    if is_admin {
        return ResponseAdmission::Admit;
    }
    if !is_reviewer {
        return ResponseAdmission::BlockedNotAuthorised;
    }
    if delegated_for_this_case {
        ResponseAdmission::Admit
    } else {
        ResponseAdmission::BlockedNotDelegated
    }
}

/// Everything the relay derives about a 31402's escalation boundary at
/// projection time (ADR-2011, FR6.3, FR6.4, FR4.3).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RequestBoundary {
    /// The agent's own declaration. Telemetry: kept so declared-vs-effective
    /// divergence is measurable per agent.
    pub declared: Option<RiskTier>,
    /// The tier that governs the case. The only tier a consumer reads.
    pub effective: RiskTier,
    /// The merged, panel-tightened triple the tier derives from.
    pub props: Option<TaskProperties>,
    /// Whether this otherwise-suppressible case is shown anyway (FR6.3).
    pub calibration_sample: bool,
    /// The seeded-probe digest, kept only when the panel's REGISTERED probe
    /// agent published it.
    pub probe_digest: Option<String>,
    /// The panel's pending-case deadline, copied onto the case for the cron.
    pub max_pending_hours: u32,
    /// The proposal's own expiry instant, read out of the `PatchProposal` body
    /// (ADR-2013). `None` for every request that is not an ontology proposal,
    /// and for one whose `stale_after` this relay will not vouch for.
    pub stale_after: Option<i64>,
}

/// The agent's declared tier, read from the `risk-tier` tag first and the
/// `ActionRequest` content second.
///
/// A tag is cheaper for the relay and is what agentbox stamps; the content
/// field is what the forum client's own `ActionRequest` carries. Reading both
/// means neither publisher has to change to be understood, and an absent
/// declaration stays `None` rather than becoming an accidental `Medium`.
fn declared_tier(tags: &[Vec<String>], content: &str) -> Option<RiskTier> {
    if let Some(t) = governance::extract_tag(tags, "risk-tier") {
        return Some(RiskTier::parse(t));
    }
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("risk_tier")
                .and_then(|t| t.as_str())
                .map(RiskTier::parse)
        })
}

/// Derive the whole boundary for one 31402 (ADR-2011).
///
/// `panel_tags` are the tags of the 31400 this request belongs to, where the
/// relay could resolve one. A request whose panel cannot be resolved is not
/// refused — it simply has no operator declaration to be tightened by, and
/// falls back to its own declaration and the relay's advertised default.
///
/// Pure over its inputs so the whole boundary computation is unit-testable
/// without a live D1; the env-bound shell in `project_action_request` only
/// supplies the panel row.
///
/// `calibration_key` is the relay's secret selection key. It is an input rather
/// than a constant because the whole point is that the requesting agent cannot
/// predict the sampling outcome: the agent chooses its own `d` tag, so an
/// unkeyed hash of it would let the agent grind its way out of oversight.
pub(crate) fn plan_request_boundary(
    case_id: &str,
    request_pubkey: &str,
    request_tags: &[Vec<String>],
    request_content: &str,
    panel_tags: Option<&[Vec<String>]>,
    advertised_default: RiskTier,
    calibration_key: &[u8],
) -> RequestBoundary {
    plan_boundary_with(
        governance::effective_tier,
        case_id,
        request_pubkey,
        request_tags,
        request_content,
        panel_tags,
        advertised_default,
        calibration_key,
    )
}

/// The rule that turns (panel properties, request properties, declared tier,
/// advertised default) into the effective tier: [`governance::effective_tier`]
/// for the legacy boundary, [`governance::effective_tier_bound`] for ADR-2024's.
pub(crate) type TierRule =
    fn(Option<&TaskProperties>, Option<&TaskProperties>, Option<RiskTier>, RiskTier) -> RiskTier;

/// [`plan_request_boundary`] with the tier rule as a parameter, so the legacy
/// and the operator-bound (ADR-2024) boundaries are derived by one body and
/// cannot drift apart in anything but the rule.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_boundary_with(
    tier_rule: TierRule,
    case_id: &str,
    request_pubkey: &str,
    request_tags: &[Vec<String>],
    request_content: &str,
    panel_tags: Option<&[Vec<String>]>,
    advertised_default: RiskTier,
    calibration_key: &[u8],
) -> RequestBoundary {
    let panel_props = panel_tags.and_then(TaskProperties::from_tags);
    // ADR-2013: an ontology proposal's `level` tag contributes a property floor
    // of its own — `schema` and `demotion` carry `stakes: critical`, whose
    // tier floor is `High`. It is folded in on the REQUEST side, where the
    // tightening-only merge can only ever raise the boundary: a proposer that
    // omits or misspells `level` loses the floor rather than escaping the
    // panel's. Expressing the rule as a property rather than a tier is what
    // puts the reason in `broker_cases.tp_stakes` for the reviewer to read.
    let request_props = TaskProperties::merge_opt(
        TaskProperties::from_tags(request_tags).as_ref(),
        ontology_governance::level_property_floor(request_tags).as_ref(),
    );
    let merged = TaskProperties::merge_opt(panel_props.as_ref(), request_props.as_ref());
    let declared = declared_tier(request_tags, request_content);
    let effective = tier_rule(
        panel_props.as_ref(),
        request_props.as_ref(),
        declared,
        advertised_default,
    );

    let policy = panel_tags
        .map(governance::PanelPolicy::from_tags)
        .unwrap_or_default();

    // Only a case the member surface would otherwise hide is worth sampling:
    // sampling a case that is already shown changes nothing and would inflate
    // the `calibration_shown` denominator with cases nobody chose to show.
    let suppressible =
        governance::is_member_suppressed_effective(merged.as_ref(), effective, false);
    let calibration_sample = suppressible
        && governance::is_calibration_sample(
            calibration_key,
            case_id,
            policy.calibration_sample_rate,
        );

    // A `probe` tag is honoured ONLY from the panel's registered probe agent
    // (FR6.4). From anyone else it is noise that would corrupt the catch rate,
    // so it is dropped rather than recorded.
    let probe_digest = governance::extract_tag(request_tags, governance::TAG_PROBE)
        .filter(|_| policy.is_probe_agent(request_pubkey))
        .map(str::to_string);

    RequestBoundary {
        declared,
        effective,
        props: merged,
        calibration_sample,
        probe_digest,
        max_pending_hours: policy.max_pending_hours,
        // Only an ontology proposal has an expiry, and only one that declared a
        // `level` is an ontology proposal: reading `stale_after` off any 31402
        // would let an unrelated agent give its own case a self-serving
        // deadline.
        stale_after: ontology_governance::ProposalLevel::from_tags(request_tags)
            .and_then(|_| ontology_governance::stale_after_from_content(request_content)),
    }
}

/// The `broker_cases` columns the 31403 projection reads to hydrate a case
/// aggregate (COM-16). Binds `?1` case id; deserialises to [`BrokerCaseRow`].
pub(crate) const BROKER_CASE_ROW_SQL: &str =
    "SELECT category, state, effective_tier, nostr_event_id, created_by, \
     from_share_state, to_share_state FROM broker_cases WHERE id = ?1 LIMIT 1";

/// The `broker_cases` columns the 31403 projection reads to hydrate a case
/// aggregate (COM-16). Deserialised straight from a D1 row.
#[derive(serde::Deserialize)]
pub(crate) struct BrokerCaseRow {
    pub category: String,
    pub state: String,
    /// The ADR-2011 effective tier, absent on cases projected before 0006.
    /// An absent tier imposes no human-resolution requirement of its own —
    /// the case predates the boundary rather than opting out of it.
    #[serde(default)]
    pub effective_tier: Option<String>,
    pub nostr_event_id: Option<String>,
    pub created_by: String,
    pub from_share_state: Option<String>,
    pub to_share_state: Option<String>,
}

/// The persistable result of projecting a 31403 onto a case: the row to append
/// to `broker_decisions` and the new `broker_cases.state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResponseProjection {
    pub decision_id: String,
    /// `broker_decisions.outcome` — the canonical action string.
    pub outcome: String,
    /// `broker_decisions.outcome_detail` — delegate target / pattern id /
    /// precedent scope / amend diff; `None` for approve/reject.
    pub outcome_detail: Option<String>,
    pub prior_decision_id: Option<String>,
    /// `broker_cases.state` after the decision — never `under_review` for a
    /// well-formed outcome.
    pub new_state: governance::broker::CaseState,
    pub reasoning: String,
}

/// Plan the 31403 ActionResponse projection (COM-16 / F3).
///
/// This is the relay's consumer of the tested escalation state machine: it
/// hydrates a `BrokerCase` from the case's D1 row (a missing request remains
/// unresolved until a later redelivery) and
/// routes the parsed outcome through **`DecisionOrchestrator::decide`**, so a
/// `delegate`/`promote`/`precedent` outcome reaches the matching `CaseState`
/// instead of the former fixed `under_review` fallback. The `Env`/D1 read + write
/// stay in `decision_gate` (which runs it before storage); this pure seam is what makes
/// the lifecycle unit-testable in the worker crate without a live D1.
///
/// ADR-2011 / DDD §6 invariants 4 and 8: a case whose **effective** tier is
/// `High` or `Critical` reaches `Decided` only through a *human* 31403. The
/// resolver is read from the response's own `decided_by` field, so a reasoner
/// stamping `system:whelk-gate` cannot close a case the boundary reserves for a
/// person. This is the assertion path EXP-AC-003 requires: the admission gate
/// already establishes that the signer is an admin or a delegated reviewer, and
/// this establishes that the *outcome* is a human's.
pub(crate) fn plan_action_response(
    case_id: &str,
    case_row: Option<&BrokerCaseRow>,
    event_id: &str,
    content: &str,
    responder_pubkey: &str,
    latest_decision_id: Option<String>,
    now: u64,
) -> std::result::Result<ResponseProjection, governance::broker::OrchestrationError> {
    use governance::broker::{
        CaseCategory, CaseSnapshot, CaseState, DecisionOrchestrator, DecisionOutcome, ShareState,
    };

    // Parse the typed outcome from the signed 31403 content; a malformed or
    // unknown action is rejected (the case is left untouched, never parked).
    let outcome = DecisionOutcome::from_response_content(content).ok_or_else(|| {
        governance::broker::OrchestrationError::ShareTransitionRejected(
            "unrecognised or malformed 31403 action response".to_string(),
        )
    })?;
    let reasoning = serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("reasoning")
                .and_then(|r| r.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let decision_id = format!("dec-{}", &event_id[..16.min(event_id.len())]);

    // Invariant 4: only a human closes a high/critical case. An absent
    // `effective_tier` is a case projected before 0006 and imposes nothing.
    let effective = case_row
        .and_then(|r| r.effective_tier.as_deref())
        .map(RiskTier::parse);
    if let Some(tier) = effective {
        let resolver = parse_resolver(content, responder_pubkey);
        if human_resolution_required(tier) && !resolver.is_human() {
            return Err(
                governance::broker::OrchestrationError::ShareTransitionRejected(format!(
                    "effective tier {} requires a human 31403; {:?} may not resolve it",
                    tier.as_str(),
                    resolver
                )),
            );
        }
    }

    if let Some(row) = case_row {
        if !matches!(
            row.state.as_str(),
            "open"
                | "under_review"
                | "reopened"
                | "decided"
                | "resolved"
                | "rejected"
                | "delegated"
                | "promoted"
                | "precedent"
                | "closed"
                | "superseded"
        ) {
            return Err(
                governance::broker::OrchestrationError::ShareTransitionRejected(
                    "unknown persisted case state; repair before deciding".into(),
                ),
            );
        }
    }
    let snapshot = match case_row {
        Some(row) => CaseSnapshot {
            id: case_id.to_string(),
            category: CaseCategory::parse(&row.category),
            created_by: row.created_by.clone(),
            state: CaseState::parse(&row.state),
            from_state: row.from_share_state.as_deref().and_then(ShareState::parse),
            to_state: row.to_share_state.as_deref().and_then(ShareState::parse),
            latest_decision_id,
        },
        None => {
            return Err(
                governance::broker::OrchestrationError::ShareTransitionRejected(
                    "request case has not projected; retry after request".to_string(),
                ),
            )
        }
    };

    // Hydrate the aggregate and route through the tested orchestrator.
    let mut case = snapshot.hydrate(now);
    let orch = DecisionOrchestrator;
    let report = orch.decide(
        &mut case,
        decision_id.clone(),
        outcome.clone(),
        responder_pubkey,
        reasoning.clone(),
        now,
    )?;

    Ok(ResponseProjection {
        decision_id,
        outcome: outcome.action_str().to_string(),
        outcome_detail: outcome.detail().map(str::to_string),
        prior_decision_id: report.entry.prior_decision_id.clone(),
        new_state: case.state,
        reasoning,
    })
}

/// F6 (DDD §7a): the derived decision id the relay assigns a governance event.
///
/// The 31403 projection keys `broker_decisions.decision_id` as `dec-<first 16
/// hex of the event id>`. Supersession references a *prior decision event* by
/// `e`-tag; resolving that event id to its decision id is this same deterministic
/// derivation, so the superseded row can be located without a second lookup.
pub(crate) fn decision_id_for_event(event_id: &str) -> String {
    governance::decision_id_for_event(event_id)
}

/// The persistable result of projecting a *superseding* 31403 onto a case
/// (F6, `DDD-judgment-broker-context.md` §7a). Distinct from
/// [`ResponseProjection`]: it also names the decision it supersedes, so the
/// projection can mark that prior row `superseded_by` (retained, auditable —
/// never mutated) while appending this one and moving the case to `Superseded`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SupersessionProjection {
    /// `broker_decisions.decision_id` of the superseding decision.
    pub decision_id: String,
    /// The decision id this supersedes: the superseding row's
    /// `prior_decision_id` AND the value written to the superseded row's
    /// `superseded_by` column.
    pub superseded_decision_id: String,
    pub outcome: String,
    pub outcome_detail: Option<String>,
    pub reasoning: String,
    /// `broker_cases.state` after the supersession — always `Superseded` for a
    /// well-formed, authorised supersede.
    pub new_state: governance::broker::CaseState,
}

/// Why a superseding 31403 was rejected at the projection (F6, DDD §7a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupersessionError {
    /// The superseder is neither the original signer nor a higher governance
    /// role (§7a.1). The `RelayGovernanceGate` rejects this on ingest.
    Unauthorised { superseder: String },
    /// The superseding content carried no recognised `DecisionOutcome`.
    MalformedOutcome,
    /// No stated reason (§7a.2 point 3).
    MissingReason,
    /// The `supersedes` `e`-tag did not resolve to a prior decision.
    MissingSupersededDecision,
    /// The superseded decision belongs to a different case than the one the
    /// superseding event names in its `d` tag. Without this, a signer who may
    /// supersede on case B could mark case A's decision `superseded_by`.
    CaseMismatch,
    /// The superseded decision already has a successor; only the current
    /// effective decision of a case may be superseded.
    TargetAlreadySuperseded,
    /// The case's persisted state does not admit a supersession (an `open` or
    /// `under_review` case gets a first-order decision, not a supersession).
    StateNotSupersedable(String),
    /// The case named by the `d` tag has no row. Refused, not treated as a case
    /// created by the empty string.
    CaseMissing,
    /// The case's effective tier is `high` or `critical` and the superseding
    /// decision is machine-produced (ADR-2011 §4, DDD §6 invariant 4).
    HumanRequired,
    /// The superseder created the case (the aggregate's self-review guard).
    SelfReview,
}

impl SupersessionError {
    /// The wire token: `blocked: <token>` at ingest, or `stage_error` once the
    /// receipt exists.
    pub(crate) fn token(&self) -> String {
        match self {
            Self::Unauthorised { .. } => "supersession_unauthorised".into(),
            Self::MalformedOutcome => "supersession_outcome_malformed".into(),
            Self::MissingReason => "supersession_reason_missing".into(),
            Self::MissingSupersededDecision => "supersession_target_missing".into(),
            Self::CaseMismatch => "supersession_case_mismatch".into(),
            Self::TargetAlreadySuperseded => "supersession_target_already_superseded".into(),
            Self::StateNotSupersedable(state) => {
                format!("supersession_state_not_supersedable:{state}")
            }
            Self::CaseMissing => "supersession_case_missing".into(),
            Self::HumanRequired => "supersession_human_required".into(),
            Self::SelfReview => "self_review".into(),
        }
    }
}

/// What the relay read from D1 about the case a supersession targets, so the
/// plan can check the decision chain and the case state before the aggregate is
/// asked anything (the published aggregate's `supersede` never reads its state).
#[derive(Clone, Copy)]
pub(crate) struct SupersessionContext<'a> {
    /// The case named by the superseding event's own `d` tag.
    pub case_id: &'a str,
    /// The case the superseded decision row belongs to.
    pub superseded_case_id: &'a str,
    /// The superseded decision's `superseded_by`: `None` while it is effective,
    /// or the superseding event's own decision id once the relay has taken the
    /// successor slot for it; any other value means another successor holds it.
    pub superseded_by: Option<&'a str>,
    /// The `d`-tag case's row; `None` when the case does not exist.
    pub case_row: Option<&'a BrokerCaseRow>,
}

/// Case states a supersession may act on, held with the batch SQL in `receipts`.
fn state_supersedable(state: &str) -> bool {
    receipts::SUPERSEDABLE_STATES.contains(&state)
}

/// The superseded decision row, as read at ingest and at projection.
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct SupersededDecisionRow {
    /// Who signed the decision being superseded.
    pub broker_pubkey: String,
    /// The case the decision belongs to.
    pub case_id: String,
    /// Its successor, if it has been superseded already.
    #[serde(default)]
    pub superseded_by: Option<String>,
    /// When the proposal on that case expires (ADR-2013); `None` for never.
    #[serde(default)]
    pub stale_after: Option<f64>,
    /// The tags (JSON) of the request that case holds; `None` when it is not
    /// stored.
    #[serde(default)]
    pub request_tags: Option<String>,
}

/// Why an appeal is refused (stage error `projection-failed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AppealRefusal {
    /// The appellant is not the case's requester of record.
    NoStanding,
    /// The appeal cites no known decision.
    TargetMissing,
    /// The cited decision belongs to another case.
    TargetMismatch,
    /// The case is not in a terminal state; carries the state.
    NotAppealable(String),
    /// The named case has no row.
    CaseMissing,
}

impl AppealRefusal {
    /// The `stage_error` token.
    pub(crate) fn token(&self) -> String {
        match self {
            Self::NoStanding => "appeal_no_standing".into(),
            Self::TargetMissing => "appeal_target_missing".into(),
            Self::TargetMismatch => "appeal_target_mismatch".into(),
            Self::NotAppealable(state) => format!("case_not_appealable:{state}"),
            Self::CaseMissing => "case_missing".into(),
        }
    }
}

/// Plan an appeal: only the case's requester of record (`created_by`, compared
/// case-insensitively per KF-6) may appeal, the appeal must cite a decision on
/// that same case, and the case must be in an appealable terminal state.
///
/// The signer of the decision does not appeal, they supersede under §7a.1;
/// admins and other agents have no standing here. `APPEAL_REOPEN_SQL` repeats
/// the same three conditions so a case that moves between this read and the
/// batch changes nothing.
pub(crate) fn plan_appeal(
    appellant: &str,
    case_id: &str,
    case_row: Option<&BrokerCaseRow>,
    cited_decision_case_id: Option<&str>,
) -> std::result::Result<(), AppealRefusal> {
    let row = case_row.ok_or(AppealRefusal::CaseMissing)?;
    if !row.created_by.eq_ignore_ascii_case(appellant) {
        return Err(AppealRefusal::NoStanding);
    }
    let cited = cited_decision_case_id.ok_or(AppealRefusal::TargetMissing)?;
    if cited != case_id {
        return Err(AppealRefusal::TargetMismatch);
    }
    if !matches!(
        row.state.as_str(),
        "decided" | "delegated" | "promoted" | "precedent" | "superseded"
    ) {
        return Err(AppealRefusal::NotAppealable(row.state.clone()));
    }
    Ok(())
}

/// Ingest shape check for an appeal-marked 31402. The appeal must name its case
/// in a `case` tag, and its `d` tag (the replaceable key, NIP-33) must differ
/// from it: an appeal with `d` equal to the case id would replace the requester's
/// own original signed request, against ADR-2010's "preserve verifiable signed
/// decision history". `true` means the shape is refused.
pub(crate) fn appeal_shape_refused(event: &NostrEvent) -> bool {
    let d = governance::extract_d_tag(&event.tags).unwrap_or("");
    match filter::tag_value(event, "case") {
        Some(case) => case.is_empty() || d.is_empty() || case == d,
        None => true,
    }
}

/// Plan the *supersession* projection for a superseding kind-31403 (F6,
/// `DDD-judgment-broker-context.md` §7a).
///
/// Pure seam behind the async [`NostrRelayDO::project_supersession`] and the
/// ingest-time authority gate, mirroring how [`plan_action_response`] is the pure
/// seam over `DecisionOrchestrator::decide`. It:
///
/// 1. computes the §7a.1 authority (`supersede_authority`) from the original
///    signer + role ranks the relay supplies;
/// 2. routes the superseding decision through the single-sourced aggregate
///    `BrokerCase::supersede`, which enforces authority, a stated reason and
///    outcome-detail completeness, appends the superseding decision **without
///    mutating the prior one**, and moves the case to `Superseded`.
///
/// An unauthorised superseder yields `Err(Unauthorised)` — the testable rejection
/// the canon requires (§7a.4). `superseded_event_id` is the `e`-tag target;
/// `original_signer`/`original_rank`/`superseder_rank` and the
/// [`SupersessionContext`] are read from D1 by the async caller.
///
/// Before the aggregate is consulted the plan refuses (in this order): a missing
/// case, a superseded decision from another case, a decision that is no longer
/// effective, a case state that does not admit supersession, and a machine
/// decider on a high or critical case. These guards live here and in the batch
/// SQL, not in core: the published `BrokerCase::supersede` never reads its state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_supersession(
    superseding_event_id: &str,
    superseded_event_id: Option<&str>,
    content: &str,
    superseder_pubkey: &str,
    original_signer: &str,
    original_rank: u8,
    superseder_rank: u8,
    ctx: &SupersessionContext<'_>,
    now: u64,
) -> std::result::Result<SupersessionProjection, SupersessionError> {
    use governance::broker::{
        supersede_authority, CaseCategory, CaseSnapshot, CaseState, DecisionOutcome,
    };

    let superseded_event_id =
        superseded_event_id.ok_or(SupersessionError::MissingSupersededDecision)?;
    if superseded_event_id.is_empty() {
        return Err(SupersessionError::MissingSupersededDecision);
    }
    let superseded_decision_id = decision_id_for_event(superseded_event_id);

    let outcome = DecisionOutcome::from_response_content(content)
        .ok_or(SupersessionError::MalformedOutcome)?;
    let reasoning = serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| {
            v.get("reasoning")
                .and_then(|r| r.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();

    let Some(row) = ctx.case_row else {
        return Err(SupersessionError::CaseMissing);
    };
    if ctx.superseded_case_id != ctx.case_id {
        return Err(SupersessionError::CaseMismatch);
    }
    // The relay takes the target's successor slot for this event before
    // storing it (`supersession_gate`), so a mark naming this very event is
    // its own claim, not another successor.
    let superseding_decision_id = decision_id_for_event(superseding_event_id);
    if ctx
        .superseded_by
        .is_some_and(|by| by != superseding_decision_id)
    {
        return Err(SupersessionError::TargetAlreadySuperseded);
    }
    if !state_supersedable(&row.state) {
        return Err(SupersessionError::StateNotSupersedable(row.state.clone()));
    }
    if let Some(tier) = row.effective_tier.as_deref().map(RiskTier::parse) {
        if human_resolution_required(tier) && !parse_resolver(content, superseder_pubkey).is_human()
        {
            return Err(SupersessionError::HumanRequired);
        }
    }

    let authority = supersede_authority(
        original_signer,
        superseder_pubkey,
        original_rank,
        superseder_rank,
    );

    // Route through the single-sourced aggregate, hydrated with the case's real
    // persisted state. The snapshot's created_by preserves the self-review guard.
    let snapshot = CaseSnapshot {
        id: ctx.case_id.to_string(),
        category: CaseCategory::parse(&row.category),
        created_by: row.created_by.clone(),
        state: CaseState::parse(&row.state),
        from_state: None,
        to_state: None,
        latest_decision_id: Some(superseded_decision_id.clone()),
    };
    let mut case = snapshot.hydrate(now);

    case.supersede(
        superseding_decision_id.clone(),
        superseded_decision_id.clone(),
        outcome.clone(),
        superseder_pubkey,
        reasoning.clone(),
        authority,
        now,
    )
    .map_err(|e| match e {
        governance::broker::CaseError::UnauthorisedSupersession { superseder } => {
            SupersessionError::Unauthorised { superseder }
        }
        governance::broker::CaseError::MissingSupersessionReason => {
            SupersessionError::MissingReason
        }
        governance::broker::CaseError::SelfReview { .. } => SupersessionError::SelfReview,
        _ => SupersessionError::MalformedOutcome,
    })?;

    Ok(SupersessionProjection {
        decision_id: superseding_decision_id,
        superseded_decision_id,
        outcome: outcome.action_str().to_string(),
        outcome_detail: outcome.detail().map(str::to_string),
        reasoning,
        new_state: case.state,
    })
}

/// ADR-099: resolve the EFFECTIVE principal a session's access derives from.
///
/// When device keys are enabled and the authing `pubkey` is a registered,
/// non-revoked device key, its session "acts as" the OWNER for READ scope and
/// the OWNER is the principal the write-gate allowlist is checked against. The
/// device's own signature is verified UNCHANGED upstream — this only rebinds
/// *who is treated as the principal* for access, never the event's pubkey/sig.
///
/// `device_owner` is what [`trust::device_link`] found (`Some(owner)` for a
/// non-revoked device row, `None` otherwise). `enabled` is
/// `DEVICE_KEYS_ENABLED == "true"`.
///
/// Gate-off (`enabled == false`) ⇒ identity passthrough: returns `pubkey`
/// verbatim, so a device key is just an unknown pubkey and every existing gate
/// behaves exactly as before. Gate-on with no device row ⇒ also passthrough.
///
/// Pure over its inputs so the resolution is unit-testable without a
/// `worker::Env` / D1.
/// Pure seam over [`NostrRelayDO::device_keys_enabled`]: the same decision,
/// taken on the raw `DEVICE_KEYS_ENABLED` value instead of a `worker::Env`, so
/// the relay's half of the ADR-2004 dual-worker gate is unit-testable natively.
/// Delegates to the shared rule — this crate defines no parse of its own.
pub fn device_keys_enabled_var(raw: Option<&str>) -> bool {
    switches::DEVICE_KEYS_ENABLED.is_on(&|_| raw.map(str::to_string))
}

pub fn effective_principal(pubkey: &str, device_owner: Option<&str>, enabled: bool) -> String {
    if enabled {
        if let Some(owner) = device_owner {
            return owner.to_string();
        }
    }
    pubkey.to_string()
}

// ---------------------------------------------------------------------------
// NIP-01: EVENT handling
// ---------------------------------------------------------------------------

/// Project a 31402 into `broker_cases`, keyed by its `d` tag.
///
/// A case is created once, but it must follow the request the relay currently
/// holds: 31402 is parameterised-replaceable, so a re-post with the same `d`
/// replaces the stored event, and a 31403 is only projected when it cites the
/// case's `nostr_event_id` (`receipts.rs`). With `INSERT OR IGNORE` a re-post
/// left the case on the replaced (or swept) event, and every decision on the
/// live one was stored but never applied (2026-10-05: a429e066 → 16fd671f).
///
/// The update is narrow: same author, still undecided, and strictly newer than
/// the event the case points at (a missing event counts as oldest). It keeps
/// `created_at` (case age and ageing stay honest), `created_by`, the
/// calibration mark and the probe digest, so a re-post cannot reset the clock
/// or re-roll sampling.
pub(crate) const CASE_UPSERT_SQL: &str = "INSERT INTO broker_cases \
     (id, category, subject_kind, subject_id, title, summary, state, priority, \
      created_by, nostr_event_id, created_at, updated_at, \
      declared_tier, effective_tier, tp_verifiability, tp_reversibility, tp_stakes, \
      calibration_sample, probe_digest, max_pending_hours, stale_after) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7, ?8, ?9, ?10, ?10, \
             ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19) \
     ON CONFLICT (id) DO UPDATE SET \
       category = excluded.category, subject_kind = excluded.subject_kind, \
       subject_id = excluded.subject_id, title = excluded.title, \
       summary = excluded.summary, priority = excluded.priority, \
       nostr_event_id = excluded.nostr_event_id, updated_at = excluded.updated_at, \
       declared_tier = excluded.declared_tier, effective_tier = excluded.effective_tier, \
       tp_verifiability = excluded.tp_verifiability, \
       tp_reversibility = excluded.tp_reversibility, tp_stakes = excluded.tp_stakes, \
       max_pending_hours = excluded.max_pending_hours, stale_after = excluded.stale_after \
     WHERE broker_cases.created_by = excluded.created_by \
       AND broker_cases.state IN ('open', 'under_review', 'reopened') \
       AND broker_cases.nostr_event_id <> excluded.nostr_event_id \
       AND excluded.updated_at > COALESCE( \
             (SELECT e.created_at FROM events e WHERE e.id = broker_cases.nostr_event_id), 0)";

impl NostrRelayDO {
    /// Resolve the configured NIP-42 enforcement mode (`AUTH_MODE`). Absent or
    /// unrecognised ⇒ the secure default (`nip42`). Reads a JS-boundary env var,
    /// so callers cache the result within a single handler invocation.
    pub(crate) fn auth_mode(&self) -> AuthMode {
        nip42::parse_auth_mode(
            self.env
                .var("AUTH_MODE")
                .ok()
                .map(|v| v.to_string())
                .as_deref(),
        )
    }

    /// The `RELAY_URL` var, if non-blank.
    fn relay_url_var(&self) -> Option<String> {
        self.env
            .var("RELAY_URL")
            .ok()
            .map(|v| v.to_string())
            .filter(|s| !s.trim().is_empty())
    }

    /// Extra relay URLs this relay also answers to, from the optional
    /// comma-separated `RELAY_URL_ALIASES` var (a custom domain plus the
    /// `workers.dev` host, say). Explicit config only.
    fn relay_url_aliases(&self) -> Option<String> {
        self.env
            .var("RELAY_URL_ALIASES")
            .ok()
            .map(|v| v.to_string())
            .filter(|s| !s.trim().is_empty())
    }

    pub(crate) async fn handle_event(
        &self,
        session_id: u64,
        ws: &WebSocket,
        ip: &str,
        event: NostrEvent,
    ) {
        // A retired relay (WRITES_CLOSED set) refuses every write, loudly,
        // before any other check: nothing is stored, admitted or broadcast.
        let closed = self
            .env
            .var(super::writes_closed::WRITES_CLOSED_VAR)
            .ok()
            .map(|v| v.to_string());
        if let Some(reason) = super::writes_closed::writes_closed_reason(closed.as_deref()) {
            Self::send_ok(ws, &event.id, false, &reason);
            return;
        }

        // Rate limit
        if !self.check_rate_limit(ip) {
            Self::send_notice(ws, "rate limit exceeded");
            return;
        }

        // Bound the stored row before anything reads the tags.
        if tags_too_large(&event) {
            Self::send_ok(ws, &event.id, false, TAGS_TOO_LARGE);
            return;
        }
        if names_too_many(&event) {
            Self::send_ok(ws, &event.id, false, NAMES_TOO_MANY);
            return;
        }

        // Validate event structure
        if !Self::validate_event(&event) {
            Self::send_ok(ws, &event.id, false, "invalid: event validation failed");
            return;
        }
        if let Some(reason) = unnamed_event_refusal(&event) {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // NIP-40: refuse an expired `expiration` tag, and a malformed one — the
        // retention sweep would otherwise delete an accepted event silently.
        if let Err(reason) = filter::expiration_admission(&event, auth::js_now_secs()) {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // Verify event ID and Schnorr signature before any side effects
        // including admission state changes or activity tracking.
        if nostr_bbs_core::verify_event_strict(&event).is_err() {
            Self::send_ok(
                ws,
                &event.id,
                false,
                "invalid: event id or signature verification failed",
            );
            return;
        }

        // PRD-010 G4: NIP-42 AUTH is the universal write gate. Resolve the mode
        // and whether THIS session completed the AUTH handshake ONCE, then reuse
        // both below (the mode read crosses the JS env boundary). In `nip42`
        // mode an unauthenticated session may not publish ANY event — including
        // gift wraps, which are still published over the sender's authenticated
        // socket even though the wrap itself is signed by an ephemeral key. The
        // allowlist check further down then applies as AUTHORISATION on the
        // authenticated identity (see `allowlist_denial_reason`).
        let auth_mode = self.auth_mode();
        // Whoever is signed in is read once, here: every rule below judges this key.
        let signed_in = super::session::signed_in_on(&self.sessions.borrow(), session_id);
        let session_authed = signed_in.is_some();
        if let Err(reason) = nip42::write_auth_ok(auth_mode, session_authed) {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // ADR-099: resolve the effective principal ONCE, and only now: the
        // lookup costs a D1 read and a cache entry per distinct key, so it must
        // not run for events that fail verification or the write gate, nor for
        // gift wraps (a fresh one-time key each, never a device). A registered
        // device key acts for its owner for ALLOWLIST, TRUST LEVEL and ZONE WRITE
        // only; SANCTIONS (suspension, silence, ban, mute) apply to the key AND the
        // owner; ADMIN status stays the raw signing key's own, so a device key
        // never inherits admin powers. Gate-off / non-device ⇒ `principal ==
        // event.pubkey`. The RSVP cohort check, the posts_created counter, the
        // activity stamp and the delete-any trust level below also use the
        // principal, so they agree with the trust level and zone-write path that
        // resolve through the owner; the mesh-peer, agent, reviewer, delegation
        // and supersession checks, NIP-09 own-event scope and moderation
        // mirroring stay on the raw signing key.
        let principal = if needs_owner_lookup(event.kind) {
            match self.effective_pubkey(&event.pubkey).await {
                Ok(principal) => principal,
                Err(trust::LookupFailed) => {
                    Self::send_ok(ws, &event.id, false, nip42::LOOKUP_FAILED_REASON);
                    return;
                }
            }
        } else {
            event.pubkey.clone()
        };
        let sanction_subjects = sanction_subjects(&event.pubkey, &principal);

        // NIP-59 gift wraps (kind-1059) are signed by a fresh ephemeral key per
        // message, so the author is intentionally NOT a member and the standard
        // author-membership check would always reject them. Instead, gate on the
        // RECIPIENT carried in the first `["p", <hex>]` tag: accept only if that
        // recipient is a whitelisted member. This bounds gift-wrap acceptance to
        // messages addressed to existing members (no spam to non-members) while
        // permitting the ephemeral author.
        let ingress = match nip42::is_correspondence_kind(event.kind) {
            true => crate::ingress::ingress_from_env(&self.env),
            false => Vec::new(),
        };
        if event.kind == GIFT_WRAP_KIND {
            // A recipient declared in config (`INGRESS_RECIPIENTS`) is admitted
            // without a D1 row, so an operator reset cannot silence it. Every
            // other recipient still has to be whitelisted.
            let is_ingress = gift_wrap_recipient(&event)
                .is_some_and(|pk| nostr_bbs_config::ingress::is_ingress_recipient(&ingress, &pk));
            if let Err(refusal) = self.gift_wrap_recipient_verdict(&event, is_ingress).await {
                Self::send_ok(ws, &event.id, false, refusal);
                return;
            }
        } else {
            // ADR-099: a device-authored event is admitted under its OWNER's
            // allowlist. `effective_pubkey` returns the owner for a registered
            // non-revoked device key when DEVICE_KEYS_ENABLED, else the author
            // pubkey verbatim (gate-off / non-device ⇒ unchanged behaviour). The
            // event's signature was already verified strictly above against the
            // device's own key; we only rebind WHO the allowlist is checked for.
            match self.whitelist_lookup(&principal).await {
                Ok(true) => {}
                Ok(false) => {
                    // NIP-42 semantics: a denial AFTER a completed AUTH is
                    // `restricted:` (authenticated but not authorised),
                    // distinct from `auth-required:`. Legacy `allowlist` mode
                    // keeps the historical `blocked:` message.
                    let reason = nip42::allowlist_denial_reason(auth_mode, session_authed);
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
                Err(e) => {
                    // Still refused (fail closed), but not as "not allowed":
                    // members were told they were off the allowlist whenever
                    // D1 was overloaded (2026-11-26).
                    console_error!("EVENT {}: whitelist lookup failed: {e}", event.id);
                    Self::send_ok(ws, &event.id, false, nip42::LOOKUP_FAILED_REASON);
                    return;
                }
            }
        }

        // F11 (PRD-010): When mesh federation is active, events arriving from
        // a recognised mesh peer (listed in MESH_ALLOWED_REMOTE_DIDS) are
        // filtered against the federated_kinds allowlist. Local clients whose
        // pubkey is NOT in the remote DIDs list bypass this check entirely.
        if self.is_mesh_peer(&event.pubkey) && !self.is_federated_kind_allowed(event.kind) {
            Self::send_ok(
                ws,
                &event.id,
                false,
                "blocked: event kind not in federated_kinds allowlist",
            );
            return;
        }

        // ADR-2058: a private message is taken only from members and the services
        // the operator has configured, by who is signed in here. WI-2: a suspension,
        // silence, ban or mute of the author, or of whoever is signed in here.
        let refused = super::private_senders::sender_refusal(
            self,
            &event,
            signed_in.as_deref(),
            &ingress,
            &sanction_subjects,
        );
        if let Some(reason) = refused.await {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // Trust-level gating for specific event kinds
        // P2-03: cached lookup — same TTL entry reused from above if still fresh.
        let admin_flag = self.admin_cache.lookup(&event.pubkey, &self.env).await;
        let is_admin = admin_flag == Ok(true);
        if !is_admin {
            let trust_level = trust::get_trust_level(&principal, &self.env).await;

            // kind-40 (channel creation): TL2+ required
            if event.kind == 40 && trust_level < TrustLevel::Regular {
                Self::send_ok(
                    ws,
                    &event.id,
                    false,
                    "restricted: TL2+ required for channel creation",
                );
                return;
            }

            // kind-41 (channel metadata/pin): TL2+ for own channel, TL3+ for any
            if event.kind == 41 {
                let Some(channel_id) = filter::channel_tag(&event) else {
                    Self::send_ok(ws, &event.id, false, "invalid: missing channel tag");
                    return;
                };
                if trust_level < TrustLevel::Regular {
                    Self::send_ok(
                        ws,
                        &event.id,
                        false,
                        "restricted: TL2+ required for channel metadata",
                    );
                    return;
                }
                // If TL2 (not TL3), verify they are the channel creator
                if trust_level < TrustLevel::Trusted
                    && !self
                        .is_channel_creator(&sanction_subjects, &channel_id)
                        .await
                {
                    Self::send_ok(
                        ws,
                        &event.id,
                        false,
                        "restricted: TL3+ required to modify others' channels",
                    );
                    return;
                }
                // ADR-2037 review: the channel must be a stored kind-40 with
                // exactly this id, as for kind-42 (a mixed-case alias would
                // miss its channel_zones row and skip the zone gate).
                // A D1 failure is retryable and is not remembered as "unknown".
                let known = self.stored_channel_known(&channel_id).await;
                if let Some(reason) = channel_known_rejection(&known) {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
                // ADR-2037 review: a channel's metadata (name, about,
                // picture, pin/unpin control) is written only by those who may
                // write its zone, as its kind-42 posts are. A zone-config pin
                // decides the zone first; an unanswered lookup refuses.
                let zone_cfg = ZoneConfig::load(&self.env);
                let zone = zone_for_write(self.cached_channel_zone(&channel_id, &zone_cfg).await);
                let may_write = match &zone {
                    Ok(Some(z)) => trust::has_zone_write_access(&principal, z, &self.env).await,
                    _ => false,
                };
                if let Some(reason) = channel_metadata_zone_rejection(&zone, may_write) {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }

            // kind-1984 (report): TL1+ required
            if event.kind == KIND_REPORT_NIP56 && trust_level < TrustLevel::Member {
                Self::send_ok(
                    ws,
                    &event.id,
                    false,
                    "restricted: TL1+ required to report content",
                );
                return;
            }

            // kind-5 (deletion): below TL3, every `e` target must be the
            // signer's own stored event, a wrap to their recipient key, or an
            // id whose deletion by them was already accepted; never a sealed
            // original (moderators only). TL3+ may delete anyone's, so the
            // lookup is skipped for them altogether.
            if event.kind == 5 && trust_level < TrustLevel::Trusted {
                if let Some(reason) = self.member_deletion_gate(&event).await {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
        }

        // NIP-29: Admin-only group management kinds
        if is_nip29_admin_kind(event.kind) {
            // NIP-29 TODO: This enforces the h-tag/admin gate, but full group
            // metadata should be relay-key-generated rather than accepted from
            // arbitrary clients.
            if filter::tag_value(&event, "h").is_none() {
                Self::send_ok(ws, &event.id, false, "invalid: missing group tag");
                return;
            }
            if !is_admin {
                let reason = not_an_admin(admin_flag, "blocked: admin-only group action");
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
        }

        // Agent Control Surface Protocol: governance kinds (31400-31405) are
        // only accepted from pubkeys registered in the agent_registry table.
        // Human responses (kind 31403, approve/reject of agent action requests)
        // are exempt from the agent-registry gate but, per P1-6, MUST come from
        // an admin -- they are privileged decisions, not generic member actions.
        //
        // Kanban exception: a kanban approval request (31402 tagged `k=30302`)
        // is a MEMBER-initiated ask — "may this card enter the approval-gated
        // column?" — so it is admitted from any whitelisted author (whitelist
        // admission already ran above). Decisions stay admin-only 31403; every
        // other 31402 remains agent-registry-gated.
        // Admitting the *ask* is safe because the column ENTRY is checked
        // separately: `kanban_approval_gate` below refuses a card version that
        // enters an approval column without an admin-approved request.
        //
        // The exception is confined to the kanban namespace, checked first and
        // for every author: a kanban request must have a `kanban-approval:` `d`,
        // and no other 31402 may use that prefix. A case id belongs to the
        // first request that opens it (`CASE_UPSERT_SQL`), so a member's kanban
        // request with a governance case's `d` (predictable from public labels)
        // used to take the case before its agent asked, after which every
        // decision on the agent's request was refused before storage. Who may publish a 31402 at all: an active
        // registered agent (any `d` outside the kanban namespace), or any
        // whitelisted member (kanban namespace only).
        if let Some(reason) = nostr_bbs_core::kanban_namespace_refusal(&event) {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }
        // Nor is a kanban request no approver could sign for, once the approval
        // gate is `enforce`; in `warn` it is logged and stored
        // (`kanban_request.rs`).
        match super::kanban_request::on_write(&event, self.kanban_approval_gate_mode()) {
            Ok(None) => {}
            Ok(Some(line)) => console_warn!("{line}"),
            Err(reason) => {
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
        }
        if governance::is_governance_kind(event.kind)
            && event.kind != governance::KIND_ACTION_RESPONSE
            && !nostr_bbs_core::is_kanban_approval_request(&event)
            && !self.is_registered_agent(&event.pubkey).await
        {
            Self::send_ok(
                ws,
                &event.id,
                false,
                "blocked: pubkey not in agent registry",
            );
            return;
        }

        // An event whose projection (or whose pre-storage
        // governance gates) needs a table the schema pass has not completed
        // is refused here, before storage, with a retryable error naming the
        // table. Before, the projection failed after the event was stored and
        // acknowledged, and a gate that read a missing column took the error
        // for "nothing found" (the rationale check was skipped). See
        // `projection_schema`.
        if let Some(reason) = self.projection_schema_refusal(event.kind).await {
            Self::send_ok(ws, &event.id, false, &reason);
            return;
        }

        // ADR-2024 option 2: a non-kanban 31402 (not an appeal) opens or
        // re-posts only a case id inside the prefix an admin assigned to its
        // author's registry row. `GOVERNANCE_CASE_NAMESPACE=warn` (default)
        // admits and logs a request outside it; `enforce` refuses it here,
        // before storage, with `blocked: case_id_outside_agent_namespace` or
        // `blocked: agent_case_prefix_unassigned`. See `case_namespace`.
        if let Some(reason) = self.case_namespace_refusal(&event).await {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // KF-44: a kind-5 that names a governance event the relay has
        // projected (a request a case holds, a decision or supersession with a
        // decision row, an admitted appeal) is refused whole, for every
        // signer, before it is stored and so before anything is deleted or
        // tombstoned: `blocked: governance_event_protected`. Before, deleting
        // the decision in force left its row standing without the signed
        // evidence. See `governance_deletion`.
        if let Some(reason) = self.governance_deletion_refusal(&event).await {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // P1-6 + FR6.2: kind-31403 ActionResponse is admin-only, EXCEPT for a
        // `reviewer`-role pubkey deciding a case an admin explicitly delegated
        // to it. That exception is what lets a junior reviewer do substantive
        // review work (C5) without being handed the whole governance surface:
        // the delegation is scoped to one case and the delegating admin stays
        // on the row. Everyone else is refused exactly as before.
        if event.kind == governance::KIND_ACTION_RESPONSE {
            if let Some(reason) =
                super::decision_gate::response_ingest_refusal(self, &event, is_admin).await
            {
                Self::send_ok(ws, &event.id, false, not_an_admin(admin_flag, reason));
                return;
            }
        }

        // A 31403 whose content a moderator removed is refused before every
        // other gate (`blocked: decision_removed_by_moderation`), read from
        // the decision row's removal record, which outlives the tombstones: a
        // database reset empties those, and before this check a removed
        // orphan had none. A resend of the original is never stored again.
        if let Err(reason) = super::decision_gate::removed_decision_refusal(self, &event).await {
            Self::send_ok(ws, &event.id, false, &reason);
            return;
        }

        // F6 (DDD §7a): a *superseding* kind-31403 — one carrying an `e`-tag
        // with the `supersedes` marker — is checked here, before storage, by
        // everything its projection checks: the target exists, is on the same
        // case and is the head of its chain; the signer is the target's signer
        // or of a strictly higher governance role (§7a.1); and the plan
        // (stated reason, supersedable state, human decider on a high case,
        // no self-review) holds. Its successor slot is taken just before the
        // save below, so two supersessions of one decision cannot both be
        // stored. See `supersession_gate`.
        let admitted_supersession = match super::supersession_gate::admit(self, &event).await {
            Ok(admitted) => admitted,
            Err(reason) => {
                Self::send_ok(ws, &event.id, false, &reason);
                return;
            }
        };

        // A first-order kind-31403 (no `supersedes` tag) is checked here,
        // before storage, by everything its projection checks: the case is
        // open to a decision (otherwise `blocked: case_already_decided`), a
        // recognised outcome, a human on a high case, no self-review, a
        // complete outcome and a forward share move. It is then projected
        // before it is stored (the projection batch is the claim on the
        // case), so a decision on a decided case never replaces the signer's
        // decision in force, and of two decisions racing on one open case
        // only one is stored. See `decision_gate`.
        let admitted_decision = match super::decision_gate::admit(self, &event).await {
            Ok(admitted) => admitted,
            Err(reason) => {
                Self::send_ok(ws, &event.id, false, &reason);
                return;
            }
        };

        // Appeal standing (DDD §7a.2): an appeal-marked 31402 must name its case in
        // a `case` tag distinct from its `d` tag, or it would replace the
        // requester's own signed request. Refused before storage, so no receipt.
        if event.kind == governance::KIND_ACTION_REQUEST
            && governance::extract_appeal_target(&event.tags).is_some()
            && appeal_shape_refused(&event)
        {
            Self::send_ok(ws, &event.id, false, "blocked: appeal_shape");
            return;
        }

        // An appeal is checked here, before storage, by everything its
        // projection checks (DDD §7a.2): the case exists, the appellant is
        // its requester of record, the cited decision exists and is on that
        // case, and the case is decided. It reopens the case before it is
        // stored, so of two appeals of one case only one is stored. A refused
        // appeal is `OK false`, not stored and not broadcast. See
        // `appeal_gate`.
        let admitted_appeal = match super::appeal_gate::admit(self, &event).await {
            Ok(admitted) => admitted,
            Err(reason) => {
                Self::send_ok(ws, &event.id, false, &reason);
                return;
            }
        };

        // A request its case would not take is refused before storage
        // (`blocked: case_held_by_another_request`, governance contract v1):
        // the case named by its `d` belongs to another author, is decided, or
        // holds a newer request. Before, it was stored and acknowledged while
        // the case kept the other request. See
        // `case_holding`.
        if super::case_holding::opens_or_reposts_case(&event) {
            let held = self.case_holder(governance::request_case_id(&event)).await;
            if let Some(reason) = super::case_holding::request_ingest_refusal(&event, &held) {
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
        }

        // A `sealed` tag belongs only on a kind-42 envelope (finding 1: any
        // other kind carrying one could steer sealed-target resolution), and
        // the topic marker only on a topic root, never beside a reply tag.
        if event.kind != 42 && nostr_bbs_sealed_original::has_sealed_tag(&event.tags) {
            Self::send_ok(
                ws,
                &event.id,
                false,
                "invalid: sealed tag on a non-channel-message kind",
            );
            return;
        }
        if event.kind == 42
            && nostr_bbs_sealed_original::reply_root_of(&event).is_some()
            && event.tags.iter().any(|t| {
                t.len() >= 2 && t[0] == "t" && t[1] == nostr_bbs_sealed_original::TOPIC_MARKER
            })
        {
            Self::send_ok(ws, &event.id, false, "invalid: topic marker on a reply");
            return;
        }

        // Zone enforcement for channel messages (kind-42)
        if event.kind == 42 {
            let Some(channel_id) = filter::channel_tag(&event) else {
                Self::send_ok(ws, &event.id, false, "invalid: missing channel tag");
                return;
            };
            // F2: the channel must be a stored kind-40 and a reply's topic
            // must be a stored message in that same channel, so nothing can
            // be filed under a zone topic (`#e:[topic]`) from outside it, or
            // posted into a made-up "channel" (which would read as unscoped).
            //
            // Ids are matched EXACTLY (stored ids are lowercase hex): a
            // mixed-case alias of a zone channel would miss its channel_zones
            // row and read as unscoped (review finding 3).
            //
            // The reply-topic and edit-target placement checks run after the
            // zone write gate below, so an author who may not write here
            // learns nothing about which messages exist in the channel.
            let channel_known = self.reference_target_channels(&channel_id, 0).await;
            if let Some(reason) = channel_write_rejection(&channel_id, &channel_known, None) {
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
            // Only a channel EXPLICITLY bound to a zone (a `channel_zones` row,
            // written solely by the admin-only /api/admin/channel-zone endpoint)
            // is write-gated. An undeclared channel is UNSCOPED: it belongs to no
            // private zone, so any whitelisted member (already gated above) may
            // post to it.
            //
            // Finding-5 fix: this previously defaulted an undeclared channel to
            // the "home" zone. Absent a matching ZONE_CONFIG entry (the four-zone
            // model ships public/friends/family/business, no "home"), the write
            // gate then denied ALL non-admins — silently write-locking every
            // freshly-created channel to admins until an admin bound it. Since
            // channel creation never writes `channel_zones`, that lockout was
            // permanent for non-admin-created channels, including the creator's
            // own new channel. Writes route through the write gate
            // (write_cohorts ?? required_cohorts) so a public zone can still be
            // read-by-all yet write-restricted.
            // F3: an unanswered lookup refuses the write (fail closed).
            let zone_cfg = ZoneConfig::load(&self.env);
            let zone = match zone_for_write(self.cached_channel_zone(&channel_id, &zone_cfg).await)
            {
                Ok(zone) => zone,
                Err(reason) => {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            };
            // ADR-2037: a post into a pinned channel encrypted to any other
            // zone's key is refused, encrypted pinned zone or not.
            if let crate::zone_config::ChannelPin::Pinned(pinned) =
                zone_cfg.pinned_zone(&channel_id)
            {
                if crate::zone_config::zk_names_other_zone(pinned, &event.tags) {
                    Self::send_ok(ws, &event.id, false, PINNED_FOREIGN_ZK_REASON);
                    return;
                }
            }
            // ADR-2017: sealed originals are admin-only and belong to encrypted
            // zones. They are exempt from the drift check in `validate_event`,
            // so this gate must reject every other shape, including a sealed
            // envelope into an unscoped channel from an admin.
            let sealed = nostr_bbs_sealed_original::has_sealed_tag(&event.tags);
            if sealed {
                let zone_encrypted = zone
                    .as_deref()
                    .map(|z| ZoneConfig::load(&self.env).is_encrypted(z));
                if let Some(reason) = sealed_write_rejection(sealed, is_admin, zone_encrypted) {
                    Self::send_ok(ws, &event.id, false, not_an_admin(admin_flag, reason));
                    return;
                }
            }
            if let Some(zone) = zone {
                if !is_admin && !trust::has_zone_write_access(&principal, &zone, &self.env).await {
                    Self::send_ok(ws, &event.id, false, "zone access denied");
                    return;
                }
                // Encrypted zones store no readable text — for anyone, admins
                // included. Shape check only; the relay holds no zone key.
                if crate::zone_config::ZoneConfig::load(&self.env).is_encrypted(&zone)
                    && !crate::zone_config::is_zone_ciphertext(&zone, &event.tags, &event.content)
                {
                    Self::send_ok(
                        ws,
                        &event.id,
                        false,
                        "blocked: encrypted zone requires zone-key ciphertext",
                    );
                    return;
                }
                // ADR-2040 decisions 10 and 11: freeze while a rotation is owed,
                // and refuse a superseded epoch. Skipped (no D1 read) unless
                // ZONE_ROTATION_ENABLED is "true"; fails open.
                if let Err(reason) = self
                    .rotation_gate(
                        &zone_cfg,
                        &zone,
                        &event.tags,
                        crate::zone_rotation::GateScope::Full,
                    )
                    .await
                {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
            // F2: a reply's topic must be a stored message in this channel.
            if let Some(root) = nostr_bbs_sealed_original::reply_root_of(&event) {
                let reply_target = self.reply_topic_channels(root).await;
                if let Some(reason) =
                    channel_write_rejection(&channel_id, &channel_known, Some(&reply_target))
                {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
            // ADR-2037 review: an edit's target must be a message in this
            // same channel, as a reply's topic must. Clients fold an edit
            // into its target wherever the edit was posted, so an edit filed
            // in another channel (another zone) could otherwise rewrite a
            // post the author can no longer write to.
            if let Some(target) = edit_target_of(&event) {
                let target_channels = self.edit_target_channels(&target).await;
                if let Some(reason) = edit_target_rejection(&channel_id, &target_channels) {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
        }

        // F4 (write side): a reaction, comment or report on a message, card or
        // calendar event needs access to its zone, and an encrypted zone takes
        // no plaintext comment. The target is resolved from D1.
        if is_reference_kind(event.kind) {
            let cfg = ZoneConfig::load(&self.env);
            let scope = self.resolve_reference_scope(&event, &cfg).await;
            // The keys a private message to the writer may be addressed to.
            let mut inbox_keys: Vec<String> = Vec::new();
            if let RefScope::Within(limits) = &scope {
                if limits.iter().any(|limit| limit.zone().is_none()) {
                    let writer = self
                        .resolve_viewer_context(Some(event.pubkey.clone()))
                        .await;
                    inbox_keys = writer.recipient_keys;
                }
            }
            let sees = |(cohorts, cohort_admin): &Groups, limit: &Limit| {
                let writer = Person {
                    pubkey: Some(&event.pubkey),
                    inbox_keys: &inbox_keys,
                    cohorts,
                    is_admin: *cohort_admin,
                };
                limit.shown_to(&writer, |zone| {
                    *cohort_admin || cfg.is_public_read(zone) || cfg.cohorts_can_read(zone, cohorts)
                })
            };
            // Before anything else is said of what the event names.
            let judge = async |groups: &Groups| {
                let unseen = reference_unseen(&scope, is_admin, |limit| sees(groups, limit));
                unseen.map_or(Ok(()), Err)
            };
            let groups = match judged_by_groups(self, &principal, judge).await {
                Ok(((), groups)) => groups,
                Err(reason) => {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            };
            let can_read = |limit: &Limit| sees(&groups, limit);
            // ADR-2037: a comment (or any reference kind) on a message in a
            // pinned channel that names another zone in a `zk` tag was
            // encrypted for the zone the channel left; refuse it.
            if event.tags.iter().any(|t| t.len() >= 2 && t[0] == "zk") {
                let pinned = match self.reference_pinned_zones(&event, &cfg).await {
                    Ok(pinned) => pinned,
                    Err(reason) => {
                        Self::send_ok(ws, &event.id, false, reason);
                        return;
                    }
                };
                if pinned_foreign_zk(&pinned, &event.tags) {
                    Self::send_ok(ws, &event.id, false, PINNED_FOREIGN_ZK_REASON);
                    return;
                }
            }
            let mut writable: Vec<String> = Vec::new();
            if let RefScope::Within(limits) = &scope {
                for zone in limits.iter().filter_map(Limit::zone) {
                    if is_admin || trust::has_zone_write_access(&principal, zone, &self.env).await {
                        writable.push(zone.to_string());
                    }
                }
            }
            if let Some(reason) = reference_write_rejection(
                &scope,
                event.kind,
                is_admin,
                can_read,
                |z| writable.iter().any(|w| w == z),
                |z| cfg.is_encrypted(z),
                |z| crate::zone_config::is_zone_ciphertext(z, &event.tags, &event.content),
            ) {
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
            // ADR-2040 decision 11: a comment encrypted to a superseded epoch.
            if event.kind == 1111 {
                if let RefScope::Within(limits) = &scope {
                    for zone in limits.iter().filter_map(Limit::zone) {
                        if let Err(reason) = self
                            .rotation_gate(
                                &cfg,
                                zone,
                                &event.tags,
                                crate::zone_rotation::GateScope::StaleOnly,
                            )
                            .await
                        {
                            Self::send_ok(ws, &event.id, false, reason);
                            return;
                        }
                    }
                }
            }
        }

        // Phase C (write side): NIP-52 calendar kinds carry their access binding
        // natively, not via a channel-id lookup. The READ path projects them
        // per-tier; the WRITE path must validate the author against the SAME
        // data-tier rules so a lower-tier author cannot inject an RSVP into, or a
        // calendar event onto, a zone they cannot fully see/write.
        //
        //   - 31925 RSVP: an RSVP attaches the author to a target event. If the
        //     author can only see that target as free/busy (or not at all), the
        //     RSVP is a privacy/integrity leak — it surfaces participation in an
        //     event the author isn't a full participant of. We resolve the TARGET
        //     from D1 (never an author-mirrored tag, which is spoofable) and
        //     compute the AUTHOR's projection tier for it; accept only on Full.
        //     Admins/owners are inherently Full. An unresolvable target denies for
        //     non-admins (deny-by-default: blocks pre-publishing RSVPs to a target
        //     that isn't visible yet).
        //
        //   - 31922/31923 calendar events: a zone-tagged event must come from an
        //     author with write access to that zone (mirrors kind-42). Untagged
        //     calendar events are unscoped and keep prior behaviour.
        if event.kind == KIND_CALENDAR_RSVP && !is_admin {
            let permitted = match self.resolve_rsvp_target(&event).await {
                Some((zone, venue)) => {
                    // `is_owner=false`: a non-admin author is never the relay owner.
                    // `project_tier` short-circuits admins/owners to Full anyway;
                    // here we ask the author's own tier for the TARGET's real zone.
                    let (author_cohorts, author_cohort_admin) =
                        self.cached_viewer_cohorts(&principal).await;
                    let tier = calendar_projection::project_tier(
                        &author_cohorts,
                        &zone,
                        venue.as_deref(),
                        false,
                        author_cohort_admin,
                    );
                    rsvp_write_permitted(&tier)
                }
                // Target not resolvable: deny by default for non-admins. Prevents
                // pre-publishing an RSVP to an event that is not yet visible.
                None => false,
            };
            if !permitted {
                Self::send_ok(ws, &event.id, false, "blocked: rsvp not permitted");
                return;
            }
        } else if nostr_bbs_core::is_kanban_kind(event.kind) {
            // A card's board is one its author can see, and its zone is that
            // board's; a board keeps its zone, whoever signs
            // (`kanban_zone.rs`). Writing there needs that zone's effective
            // write cohorts, except for admins.
            let zone = match self.kanban_write_zone(&event, &principal, is_admin).await {
                Ok(zone) => zone,
                Err(reason) => {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            };
            let has_write = match zone.as_deref() {
                Some(z) if !is_admin => {
                    trust::has_zone_write_access(&principal, z, &self.env).await
                }
                _ => is_admin,
            };
            if !calendar_write_permitted(zone.as_deref(), has_write) {
                Self::send_ok(ws, &event.id, false, "blocked: zone access denied");
                return;
            }
        } else if matches!(
            event.kind,
            nostr_bbs_core::KIND_CALENDAR_DATE_EVENT | nostr_bbs_core::KIND_CALENDAR_EVENT
        ) && !is_admin
        {
            // Only zone-tagged calendar events are write-gated; untagged events
            // are unscoped and retain prior behaviour.
            let zone = nostr_bbs_core::read_zone_tag(&event);
            let has_write = match zone {
                Some(z) => trust::has_zone_write_access(&principal, z, &self.env).await,
                None => false,
            };
            if !calendar_write_permitted(zone, has_write) {
                Self::send_ok(ws, &event.id, false, "blocked: zone access denied");
                return;
            }
        }

        // An intent, a kanban approval request or a due date carries the zone of
        // the board it is about (`kanban_zone.rs`).
        if let Some(reason) = self
            .kanban_quote_refusal(&event, &principal, is_admin)
            .await
        {
            Self::send_ok(ws, &event.id, false, reason);
            return;
        }

        // NIP-09: admins and TL3+ (Trusted) may delete anyone's events, the
        // moderation privilege the member kind-5 gate above leaves to them. The
        // encrypted copies of what they name are looked up before anything is
        // stored: were the lookup to fail afterwards, the deletion would look
        // done while the copy stayed.
        let can_delete_any = event.kind == 5
            && (is_admin
                || trust::get_trust_level(&principal, &self.env).await >= TrustLevel::Trusted);
        let sealed_copies = if can_delete_any {
            match sealed_copies_or_refusal(self.sealed_copies(&event).await.inspect_err(|e| {
                console_error!("kind-5 gate: encrypted copy lookup failed: {e}");
            })) {
                Ok(found) => found,
                Err(reason) => {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
        } else {
            Vec::new()
        };

        // Kanban approval columns: a non-admin card version that enters an
        // approval column must follow a stored, admin-approved, unspent request
        // (see `kanban_gate.rs`). `warn` (default) logs and admits; `enforce`
        // refuses. An admitted entry is claimed just before the save below.
        let gate_mode = self.kanban_approval_gate_mode();
        if event.kind == 5 && !is_admin {
            if let Some(reason) = self.kanban_deletion_gate(&event).await {
                if gate_mode == kanban_gate::GateMode::Enforce {
                    Self::send_ok(
                        ws,
                        &event.id,
                        false,
                        &format!("blocked: {}", reason.token()),
                    );
                    return;
                }
                console_warn!("{}", kanban_gate::would_refuse_line(reason));
            }
        }
        let mut approved_entry: Option<nostr_bbs_core::ApprovedEntry> = None;
        if kanban_gate::kanban_gate_applies(event.kind, is_admin) {
            match self.kanban_approval_gate(&event).await {
                kanban_gate::KanbanGate::NotGated => {}
                kanban_gate::KanbanGate::Admitted(entry) => approved_entry = Some(entry),
                kanban_gate::KanbanGate::Refused(reason) => {
                    if gate_mode == kanban_gate::GateMode::Enforce {
                        Self::send_ok(
                            ws,
                            &event.id,
                            false,
                            &format!("blocked: {}", reason.token()),
                        );
                        return;
                    }
                    console_warn!("{}", kanban_gate::would_refuse_line(reason));
                }
            }
        }

        // ADR-2028 decisions 4 and 6: the `zk` group hint and epoch uniqueness,
        // for the zone the event is bound to (the channel's bound zone for a
        // kind 42, the zone tag for kanban). A `zk` naming any other zone, or an
        // unscoped channel, claims nothing. Claims are bound to the owner's
        // epoch registry (ADR-2040's zone_epoch_registry): a registered epoch
        // accepts only its registered key, and an epoch above current + 1 is
        // refused, so a member can neither reserve future epochs nor block a
        // rotation by squatting the next one.
        if self.zone_groups_enabled()
            && (event.kind == 42 || nostr_bbs_core::is_kanban_kind(event.kind))
        {
            let bound: Option<String> = if event.kind == 42 {
                match filter::channel_tag(&event) {
                    Some(cid) => match zone_for_write(
                        self.cached_channel_zone(&cid, &ZoneConfig::load(&self.env))
                            .await,
                    ) {
                        Ok(zone) => zone,
                        Err(reason) => {
                            Self::send_ok(ws, &event.id, false, reason);
                            return;
                        }
                    },
                    None => None,
                }
            } else {
                nostr_bbs_core::read_zone_tag(&event).map(str::to_string)
            };
            if let Some(zone) = bound {
                if let Err(reason) = self.zone_group_gate(&zone, &event.tags).await {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
        }

        // ADR-2040: a kanban board or card that carries a `zk` for its zone tag
        // is encrypted to that zone's key and follows the kind-42 rules.
        if crate::zone_rotation::enabled(&self.env)
            && nostr_bbs_core::is_kanban_kind(event.kind)
            && event.tags.iter().any(|t| t.len() >= 2 && t[0] == "zk")
        {
            if let Some(zone) = nostr_bbs_core::read_zone_tag(&event) {
                let cfg = ZoneConfig::load(&self.env);
                if let Err(reason) = self
                    .rotation_gate(
                        &cfg,
                        zone,
                        &event.tags,
                        crate::zone_rotation::GateScope::Full,
                    )
                    .await
                {
                    Self::send_ok(ws, &event.id, false, reason);
                    return;
                }
            }
        }

        // NIP-16 event treatment
        let treatment = event_treatment(event.kind);

        if treatment == EventTreatment::Ephemeral {
            Self::send_ok(ws, &event.id, true, "");
            self.broadcast_event(&event).await;
            return;
        }

        // NIP-09: a deleted event stays deleted. Without this, anyone holding the
        // original signed copy could publish it again and every client whose
        // deletion sync no longer reaches the kind-5 would show it.
        if self.is_deleted(&event).await {
            Self::send_ok(ws, &event.id, false, "blocked: this event was deleted");
            return;
        }

        // ADR-2023: `save_event` answers `true` for an id it already holds, so
        // note a repeat submission now (before the insert) and let it not alert
        // anyone a second time.
        let push_repeat = self.push_event_known(&event).await;

        // Spend the approval that admitted this entry. The claim runs in every
        // mode so `enforce` starts from a consistent table; only `enforce`
        // acts on a lost race.
        if let Some(entry) = approved_entry.as_ref() {
            if let Err(reason) = self
                .claim_kanban_approval(entry, &event.id, gate_mode)
                .await
            {
                if gate_mode == kanban_gate::GateMode::Enforce {
                    Self::send_ok(
                        ws,
                        &event.id,
                        false,
                        &format!("blocked: {}", reason.token()),
                    );
                    return;
                }
                console_warn!("{}", kanban_gate::would_refuse_line(reason));
            }
        }

        // Save to D1. A supersession takes its target's successor slot first,
        // and is projected before the OK; a projection that does not commit
        // withdraws it. A first-order decision and an appeal are projected
        // first and stored after; a store that fails undoes the projection.
        // Either way `OK false` means the event is not stored, and `OK true`
        // that it is stored and projected.
        let governed = if let Some(admitted) = admitted_supersession.as_ref() {
            Some(super::supersession_gate::store_and_project(self, &event, admitted).await)
        } else if let Some(admitted) = admitted_decision.as_ref() {
            Some(super::decision_gate::project_and_store(self, &event, admitted).await)
        } else if let Some(admitted) = admitted_appeal.as_ref() {
            Some(super::appeal_gate::project_and_store(self, &event, admitted).await)
        } else {
            None
        };
        let stored = match governed {
            Some(Ok(stored)) => stored,
            Some(Err(reason)) => {
                Self::send_ok(ws, &event.id, false, &reason);
                return;
            }
            None => self.save_event(&event, treatment).await,
        };
        let saved = stored.is_saved();
        if !saved {
            if let Some(entry) = approved_entry.as_ref() {
                // Two copies of one event can race: the duplicate's save may
                // answer false while the other copy stored it. Only give the
                // claim back when the event is really not stored.
                let stored_after = self.kanban_event_known(&event.id).await;
                if kanban_gate::should_release_claim(stored_after) {
                    self.release_kanban_approval(&entry.request_id, &event.id)
                        .await;
                }
            }
        }
        if saved && super::case_holding::opens_or_reposts_case(&event) {
            // Project the request before acknowledging it, and read the case
            // back: a request that raced another first request past the gate
            // above and lost is withdrawn and refused, so `OK true` means the
            // case holds this request and `OK false` means it is not stored.
            let recorded = self.project_action_request(&event).await;
            let held = self.case_holder(governance::request_case_id(&event)).await;
            let refusal = if recorded {
                super::case_holding::request_projection_refusal(&event, &held)
            } else {
                Some(super::case_holding::CASE_NOT_RECORDED)
            };
            if let Some(reason) = refusal {
                if stored == super::storage::Stored::New {
                    self.withdraw_request(&event).await;
                }
                Self::send_ok(ws, &event.id, false, reason);
                return;
            }
            // The case now holds this request: the one it replaced is no
            // longer protected from the prune, which the store skipped.
            self.prune_replaced_requests(&event).await;
        }
        if saved {
            // ADR-2039: bring the topic-page memo up to date before the OK,
            // so a writer who then asks for the page holding their post
            // finds it. A kind-5's targets leave the memo here too: its
            // deletes run after the OK, and a page answered in between must
            // not come from a memo that predates the deletion. The memo
            // takes a save only for a row it inserted: a repeat of a stored
            // event changed nothing and must not cost a topic its memo. (A
            // repeated kind-5 names rows already gone, which no memo holds.)
            self.topic_pages
                .note_saved(&event, stored, auth::js_now_secs());
            if event.kind == 5 {
                self.topic_pages
                    .note_deleted(super::topic_page::deletion_targets(&event));
            }
            Self::send_ok(ws, &event.id, true, "");
            self.broadcast_event(&event).await;
            // Activity tracking: increment posts_created and update last_active
            // for content-producing event kinds (kind-1 text, kind-9 chat, kind-42 channel msg,
            // kind-40 channel create, kind-7 reaction, kind-1984 report).
            if counts_as_post(event.kind) {
                trust::increment_posts_created(&principal, &self.env).await;
            }
            // ADR-2018: the `last_active_at` stamp and promotion check are
            // coalesced to one flush per pubkey per window; `posts_created`
            // above stays exact because it is the promotion counter itself.
            self.note_write_activity(&principal).await;

            // NIP-09: Process deletion events. Same-author targets always
            // delete; whoever `can_delete_any` may delete anyone's events.
            if event.kind == 5 {
                self.process_deletion(&event, can_delete_any, &sealed_copies)
                    .await;
                // ADR-2039: the rows are gone now. A topic walked between
                // the OK and this point may still list them: drop it, and
                // stop any walk still in flight from being remembered.
                self.topic_pages
                    .note_deleted(super::topic_page::deletion_targets(&event));
            }

            // NIP-56: Process report events -- insert into reports table and check auto-hide
            if event.kind == KIND_REPORT_NIP56 {
                self.process_report(&event).await;
            }

            // WI-2 + P0-4(a): mirror moderation-action Nostr events (kind 30910
            // ban, 30911 mute, 30915 unban, 30916 unmute) into the local
            // `moderation_actions` table so the ingress gate can reject content
            // from muted/banned authors AND so a lifted ban/mute stops being
            // enforced. Only respected when the signer is an admin on this relay.
            if matches!(event.kind, KIND_BAN | KIND_MUTE | KIND_UNBAN | KIND_UNMUTE) && is_admin {
                self.mirror_moderation_action(&event).await;
                if let Some(target) = moderation_target(&event) {
                    self.mod_cache.invalidate(&target);
                }
            }

            // Governance events (31402 requests and appeals, 31403 decisions
            // and supersessions) were projected before the OK above
            // (`case_holding`, `appeal_gate`, `decision_gate`,
            // `supersession_gate`); nothing is projected after it.

            // ADR-2023: wake members whose app is closed. Last, so the DO's
            // own bookkeeping above never queues behind recipient lookups;
            // the sender already has their OK, and the pushes themselves go
            // out under `wait_until`.
            if !push_repeat {
                self.push_fanout(&event, signed_in).await;
            }
        } else {
            Self::send_ok(ws, &event.id, false, "error: failed to save event");
        }
    }

    fn validate_event(event: &NostrEvent) -> bool {
        event_shape_ok(event, auth::js_now_secs())
    }
}

/// Whether an event may go on to its signature check at time `now`: its
/// identifiers, sizes and `created_at` are within the relay's limits.
fn event_shape_ok(event: &NostrEvent, now: u64) -> bool {
    if !identifiers_ok(event) {
        return false;
    }

    let is_reg = event.kind == 0 || event.kind == 9024;
    let max_content = if is_reg {
        MAX_REGISTRATION_CONTENT_SIZE
    } else {
        MAX_CONTENT_SIZE
    };
    if event.content.len() > max_content {
        return false;
    }

    if event.tags.len() > MAX_TAG_COUNT {
        return false;
    }
    for tag in &event.tags {
        for v in tag {
            if v.len() > MAX_TAG_VALUE_SIZE {
                return false;
            }
        }
    }

    timestamp_drift_ok(event, now)
}

/// Why an event is refused for having no name, or `None`. Applies to the kinds
/// whose events are found by their `d`: application data, boards and cards,
/// moderation, governance and calendar. Its FIRST `d` tag must hold the name,
/// since that is the one it is stored under.
pub(crate) fn unnamed_event_refusal(event: &NostrEvent) -> Option<&'static str> {
    use nostr_bbs_core::{governance, kanban, moderation_events::MOD_KINDS};
    let named = matches!(event.kind, 30078 | 31922..=31925)
        || matches!(
            event.kind,
            kanban::KIND_KANBAN_BOARD | kanban::KIND_KANBAN_CARD
        )
        || MOD_KINDS.contains(&event.kind)
        || governance::is_governance_kind(event.kind);
    (named && filter::d_tag_value(event).is_empty())
        .then_some("invalid: event_unnamed (the first d tag of this kind must hold a name)")
}

/// Record a moderation event. Binds: id, action, target, admin, reason,
/// expiry, event id and the event's signed `created_at` (not the time of
/// receipt: the newest action wins, in the order the admin signed them).
pub(crate) const MIRROR_MODERATION_SQL: &str = "INSERT INTO moderation_actions \
     (id, action, target_pubkey, performed_by, reason, expires_at, event_id, created_at) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
     ON CONFLICT (id) DO NOTHING";

/// What a moderation event records in `moderation_actions`.
struct ModerationRow<'a> {
    id: String,
    action: &'static str,
    target: String,
    reason: Option<&'a str>,
    /// Only a mute expires (its NIP-40 `expiration` tag).
    expires_at: Option<i64>,
}

/// The row a ban, mute, unban or unmute records; `None` for another kind or an
/// event that names nobody.
fn moderation_row(event: &NostrEvent) -> Option<ModerationRow<'_>> {
    let action = match event.kind {
        KIND_BAN => "ban",
        KIND_MUTE => "mute",
        KIND_UNBAN => "unban",
        KIND_UNMUTE => "unmute",
        _ => return None,
    };
    Some(ModerationRow {
        id: format!("mirror:{}", event.id),
        action,
        target: moderation_target(event)?,
        reason: (!event.content.is_empty()).then_some(event.content.as_str()),
        expires_at: (event.kind == KIND_MUTE)
            .then(|| filter::tag_value(event, "expiration")?.parse().ok())
            .flatten(),
    })
}

/// The key a moderation event acts on, in lower case: `load_state` looks a
/// member up by their own key, which [`identifiers_ok`] holds to that spelling.
pub(crate) fn moderation_target(event: &NostrEvent) -> Option<String> {
    filter::tag_value(event, "p").map(|p| p.to_ascii_lowercase())
}

/// Whether the id, author and signature have the shape NIP-01 gives them.
///
/// The author must be lower-case hex. The signature check alone does not see
/// to that: the event id is a hash over the author as written, so an event
/// whose author is spelled in upper case verifies, and every table here would
/// then hold one key under two names (a ban or a removal on one spelling would
/// not reach the other).
pub(crate) fn identifiers_ok(event: &NostrEvent) -> bool {
    event.id.len() == 64
        && event.sig.len() == 128
        && nostr_bbs_core::nip98::is_canonical_pubkey(&event.pubkey)
}

#[cfg(test)]
mod key_spelling_tests {
    use super::*;
    use nostr_bbs_core::event::{compute_event_id, UnsignedEvent};
    use nostr_bbs_core::keys::signing_key_from_bytes;

    /// An event signed over its author as spelled, which is what a client that
    /// wanted a second identity for one key would send.
    fn signed_as(author: &str) -> NostrEvent {
        let key = signing_key_from_bytes(&[7; 32]).unwrap();
        let unsigned = UnsignedEvent {
            pubkey: author.to_string(),
            created_at: 1,
            kind: 1,
            tags: vec![vec!["p".into(), "AB".repeat(32)]],
            content: String::new(),
        };
        let id = compute_event_id(&unsigned);
        let sig = key.sign_raw(&id, &[0; 32]).unwrap();
        NostrEvent {
            id: hex::encode(id),
            pubkey: unsigned.pubkey,
            created_at: unsigned.created_at,
            kind: unsigned.kind,
            tags: unsigned.tags,
            content: unsigned.content,
            sig: hex::encode(sig.to_bytes()),
        }
    }

    #[test]
    fn an_author_spelled_in_upper_case_is_refused() {
        let author = hex::encode(
            signing_key_from_bytes(&[7; 32])
                .unwrap()
                .verifying_key()
                .to_bytes(),
        );
        let plain = signed_as(&author);
        assert!(nostr_bbs_core::verify_event_strict(&plain).is_ok());
        assert!(identifiers_ok(&plain));
        assert!(event_shape_ok(&plain, 1));

        let shouted = signed_as(&author.to_ascii_uppercase());
        assert!(nostr_bbs_core::verify_event_strict(&shouted).is_err());
        assert!(!identifiers_ok(&shouted));
        assert!(!event_shape_ok(&shouted, 1));
    }

    #[test]
    fn a_ban_is_recorded_against_the_lower_case_key() {
        assert_eq!(
            moderation_target(&signed_as(&"ab".repeat(32))),
            Some("ab".repeat(32))
        );
        // The stored row, which the ban gate reads.
        let mut e = signed_as(&"ab".repeat(32));
        assert!(moderation_row(&e).is_none(), "a post records nothing");
        e.tags.push(vec!["expiration".into(), "90".into()]);
        for (kind, action, expires) in [
            (KIND_BAN, "ban", None),
            (KIND_MUTE, "mute", Some(90)),
            (KIND_UNBAN, "unban", None),
            (KIND_UNMUTE, "unmute", None),
        ] {
            e.kind = kind;
            let row = moderation_row(&e).unwrap();
            assert_eq!((row.action, row.expires_at), (action, expires));
            assert_eq!(row.target, "ab".repeat(32));
        }
    }
}

// ---------------------------------------------------------------------------
// ADR-2017: sealed originals — pure relay decisions
// ---------------------------------------------------------------------------

/// Reject text for a sealed original from a non-admin author (ADR-2017).
pub(crate) const SEALED_ADMIN_ONLY: &str = "blocked: sealed originals are admin-only";

/// Reject text for a sealed original outside an encrypted zone (ADR-2017).
pub(crate) const SEALED_ENCRYPTED_ZONES_ONLY: &str =
    "blocked: sealed originals belong to encrypted zones";

/// Whether `event` is exempt from the [`MAX_TIMESTAMP_DRIFT`] check because it
/// is a sealed-original envelope (ADR-2017).
///
/// An envelope keeps its original's `created_at` so relay pagination and
/// ordering and clients' unread logic stay correct; migrated history is
/// usually far older than seven days. `validate_event` runs before admin
/// status is known, so the exemption is keyed on the tag alone and is safe
/// only because [`sealed_write_rejection`] then refuses the event unless the
/// author is an admin writing into an encrypted zone.
///
/// The exemption needs a **well-formed** marker
/// ([`nostr_bbs_sealed_original::parse_sealed`]) while the write gate fires on
/// **any** `sealed` tag ([`nostr_bbs_sealed_original::has_sealed_tag`]), so a
/// malformed marker can never buy the exemption without also hitting the gate.
pub(crate) fn sealed_drift_exempt(event: &NostrEvent) -> bool {
    event.kind == 42 && nostr_bbs_sealed_original::parse_sealed(&event.tags).is_some()
}

/// The `created_at` bound of `validate_event`, at wall-clock time `now`.
///
/// Every event must lie within [`MAX_TIMESTAMP_DRIFT`] of `now`. A sealed
/// original ([`sealed_drift_exempt`]) is exempt only from the *past* bound:
/// it re-publishes an event the relay once accepted, so its `created_at` can
/// be old but never further in the future than a live post's.
pub(crate) fn timestamp_drift_ok(event: &NostrEvent, now: u64) -> bool {
    if event.created_at <= now && sealed_drift_exempt(event) {
        return true;
    }
    now.abs_diff(event.created_at) <= MAX_TIMESTAMP_DRIFT
}

/// The ADR-2017 write rule for a kind-42 into a channel, or `None` to fall
/// through to the ordinary zone gate.
///
/// - `sealed`: the event carries any `sealed` tag, well formed or not
///   ([`nostr_bbs_sealed_original::has_sealed_tag`]).
/// - `is_admin`: the author is a relay admin.
/// - `zone_encrypted`: `None` when the channel is unscoped (no
///   `channel_zones` row), else whether its zone is encrypted.
///
/// Order matters: an unscoped channel otherwise lets any member post, so the
/// encrypted-zone rule must reject a sealed envelope there even from an
/// admin. The ADR-2016 ciphertext rule (`zone_config::is_zone_ciphertext`)
/// still applies afterwards, so an accepted envelope always carries a
/// well-formed `zk` tag and NIP-44 v2-shaped content.
pub(crate) fn sealed_write_rejection(
    sealed: bool,
    is_admin: bool,
    zone_encrypted: Option<bool>,
) -> Option<&'static str> {
    if !sealed {
        return None;
    }
    if !is_admin {
        return Some(SEALED_ADMIN_ONLY);
    }
    if zone_encrypted != Some(true) {
        return Some(SEALED_ENCRYPTED_ZONES_ONLY);
    }
    None
}

// ---------------------------------------------------------------------------
// NIP-01: REQ / CLOSE handling
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    pub(crate) async fn handle_req(
        &self,
        session_id: u64,
        ip: &str,
        sub_id: &str,
        filters: Vec<NostrFilter>,
    ) {
        let ws = {
            let sessions = self.sessions.borrow();
            match sessions.get(&session_id) {
                Some(s) => s.ws.clone(),
                None => return,
            }
        };

        // Per-IP rate limit, consistent with the EVENT path. REQ was previously
        // ungated, letting one IP drive unbounded D1 scans; gate it identically.
        if !self.check_rate_limit(ip) {
            Self::send_notice(&ws, "rate limit exceeded");
            return;
        }

        // What the clients ask on their own about each topic of a section is paid
        // from the address's allowance.
        let newest = filter::newest_message_targets(&filters);
        let tab = match &newest {
            None => None,
            Some(topics) => {
                let tab = self.follow_ups.tab(ip);
                let set_aside = NEWEST_ROWS * topics.len() as u64;
                match tab.and_then(|tab| tab.reserve(set_aside).map(|()| tab)) {
                    Ok(tab) => Some(tab),
                    Err(_) => {
                        self.end_sub_id(session_id, sub_id);
                        Self::send_closed(&ws, sub_id, FOLLOW_UPS_SPENT);
                        return;
                    }
                }
            }
        };

        // Check subscription limit
        {
            let sessions = self.sessions.borrow();
            if let Some(session) = sessions.get(&session_id) {
                if subscription_cap_reached(
                    session.subscriptions.len(),
                    session.subscriptions.contains_key(sub_id),
                ) {
                    // CLOSED, not only a NOTICE: NIP-01 clients treat CLOSED
                    // as the answer to this REQ; a bare NOTICE left them
                    // waiting for an EOSE that never came.
                    drop(sessions);
                    self.end_sub_id(session_id, sub_id);
                    Self::send_closed(
                        &ws,
                        sub_id,
                        "error: too many subscriptions on this connection",
                    );
                    return;
                }
            }
        }

        // Determine the requesting session's pubkey and zone access for filtering
        let session_pubkey = {
            let sessions = self.sessions.borrow();
            sessions
                .get(&session_id)
                .and_then(|s| s.authed_pubkey.clone())
        };

        // PRD-010 G4: protected-kind reads ({4,13,14,1059,30910-30916}) require
        // an authenticated session in nip42 mode. Reject the whole subscription
        // with CLOSED (NIP-42 semantics) before any D1 query. Public kinds stay
        // open to unauthenticated sockets. kind-1059's own gate + mandatory #p
        // rewrite still runs below in BOTH modes, so DM privacy never depends on
        // AUTH_MODE.
        //
        // ORDERING IS LOAD-BEARING (auth-bypass, found by deepsec-gate). Both
        // gates run BEFORE the subscription is stored, and what is stored is the
        // GATED filter, never the client's raw one. The previous order stored
        // `filters.clone()` first and shadowed the gated filters into a local
        // used only for the immediate `query_events`: a rejected subscription
        // stayed in `session.subscriptions`, and `broadcast_event` then matched
        // live events against the un-gated filter. The historical read was
        // refused and every subsequent matching event was delivered anyway.
        if nip42::protected_read_blocked(&filters, session_pubkey.is_some(), self.auth_mode()) {
            self.end_sub_id(session_id, sub_id);
            Self::send_closed(
                &ws,
                sub_id,
                "auth-required: authentication required to read protected kinds",
            );
            return;
        }

        // NIP-59: kind-1059 (Sealed DM) read gate + mandatory #p rewrite. Shared
        // with the COUNT path so both reject unauthenticated kind-1059 reads and
        // bind results to the authed recipient identically.
        //
        // Before the first await: a CLOSE for this id from now on cancels it.
        let pending_token = self.pending_reqs.borrow_mut().begin(session_id, sub_id);
        let read_set = self.wrap_read_set(&session_pubkey).await;
        let filters = match Self::gate_kind_1059_filters_with(
            filters,
            &session_pubkey,
            read_set.as_deref(),
        ) {
            Some(f) => f,
            None => {
                self.pending_reqs
                    .borrow_mut()
                    .finish(session_id, sub_id, pending_token);
                self.end_sub_id(session_id, sub_id);
                Self::send_closed(
                    &ws,
                    sub_id,
                    "auth-required: must authenticate to receive kind-1059 DMs",
                );
                return;
            }
        };

        // The client may have CLOSEd this id while we awaited (a page request
        // it gave up on), or reused it in a newer REQ: then store nothing.
        if !self
            .pending_reqs
            .borrow_mut()
            .finish(session_id, sub_id, pending_token)
        {
            return;
        }

        // Re-check the cap at insert time: concurrent REQs with distinct ids
        // all passed the first check before any of them stored.
        let over_cap = self.sessions.borrow().get(&session_id).is_some_and(|s| {
            subscription_cap_reached(s.subscriptions.len(), s.subscriptions.contains_key(sub_id))
        });
        if over_cap {
            Self::send_closed(
                &ws,
                sub_id,
                "error: too many subscriptions on this connection",
            );
            return;
        }

        // Store the AUTHORISED subscription — never the raw client filter — so
        // the live broadcast path matches against exactly what the gates above
        // permitted.
        {
            let mut sessions = self.sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&session_id) {
                session
                    .subscriptions
                    .insert(sub_id.to_string(), filters.clone());
            }
        }

        // Persist subscriptions to DO storage so they survive hibernation
        self.save_subscriptions(session_id).await;

        // Resolve the viewer's effective read scope once (ADR-099 device→owner
        // rebinding, admin status, calendar cohorts). The statement needs it:
        // what this viewer may not read takes no place under a limit.
        let zones = ZoneConfig::load(&self.env);
        let ctx = self.resolve_viewer_context(session_pubkey.clone()).await;

        // Query D1 for matching events. A failed read gets no EOSE: an empty
        // answer with EOSE reads as "complete", and members then concluded
        // they had no key grants (2026-11-26, D1 overloaded). The
        // subscription stays registered for live events, and the client's
        // REQ watchdog re-sends an unanswered REQ with backoff.
        let reads = FilterReads::default();
        let read = self.events_for(&filters, &ctx, &zones, read_set.as_deref(), &reads);
        let events = match read.await {
            Ok(events) => events,
            Err(e) => {
                console_error!("REQ {sub_id}: stored read failed, no EOSE sent: {e}");
                return;
            }
        };

        // Then apply the SHARED per-event zone/cohort/NIP-52-calendar gate
        // (`authorize_event`). The exact same gate runs on the COUNT and
        // live-broadcast paths, so the three read paths can never diverge on
        // what a viewer may read.

        // Count events actually DELIVERED to the reader this REQ (post-gate). An
        // event withheld by zone access was never read, so we tally survivors and
        // batch a single `posts_read` increment at EOSE for the TL0→TL1 promotion.
        let mut delivered: i32 = 0;
        // Together, before the per-event gate: one D1 round trip per reaction
        // took seconds on a cold relay.
        let page = self.reference_page(&events, &zones).await;
        for event in &events {
            let readable = match &read_set {
                Some(set) => gift_wrap_readable_by_any(event, set),
                None => gift_wrap_readable_by(event, session_pubkey.as_deref()),
            };
            if !readable {
                continue;
            }
            match self.authorize_event(event, &ctx, &zones, Some(&page)).await {
                ReadDecision::Deliver => {
                    Self::send_event(&ws, sub_id, event);
                    delivered += 1;
                }
                ReadDecision::DeliverAs(out) => {
                    Self::send_event(&ws, sub_id, &out);
                    delivered += 1;
                }
                ReadDecision::Withhold => {}
            }
        }
        Self::send_eose(&ws, sub_id);

        if let (Some(tab), Some(topics)) = (tab, newest) {
            let reads = reads.into_inner();
            let mut charge = 0;
            for (i, topic) in topics.iter().enumerate() {
                charge += if self.count_open(topic, &zones, &ctx).await {
                    reads.get(i).copied().flatten().unwrap_or(NEWEST_ROWS_MOST)
                } else {
                    CLOSED_TOPIC_ROWS
                };
            }
            tab.settle(NEWEST_ROWS * topics.len() as u64, Some(charge));
        }

        // O1: count this REQ's reads toward TL0→TL1 promotion. Gate on an
        // authenticated session and at least one delivered event; the
        // `increment_posts_read_by` UPDATE is whitelist-scoped, so a
        // non-member authed pubkey is a harmless no-op. We charge the read to
        // the literal session pubkey (the identity that subscribed), not the
        // device→owner `access_pubkey` rebinding used for zone reads. After the
        // batched increment, run the same `check_promotion` the EVENT path uses
        // so a reader can cross the threshold without needing to also write.
        //
        // ADR-2018: the increment, the `last_active_at` stamp (ADR-102: a
        // delivered read is activity, so a read-only member's inactivity clock
        // resets) and the promotion check are coalesced by `ActivityLedger`
        // into one flush per pubkey per window instead of three D1 writes per
        // frame. The UPDATEs are whitelist-scoped, so a non-member authed
        // pubkey is a harmless no-op.
        if delivered > 0 {
            if let Some(pk) = &session_pubkey {
                self.note_read_activity(pk, delivered).await;
            }
        }
    }

    /// Phase C: project a single NIP-52 calendar event for one viewer.
    ///
    /// The projector is the COMPLETE access decision — there is no upstream zone
    /// read-gate for calendar kinds. A live probe proved a gate-then-project
    /// ordering wrong: the gate omitted any event in a zone the viewer was not a
    /// member of, so the FreeBusy / cross-zone-Full tiers never ran. The pure
    /// projector applies the operator-approved matrix end to end
    /// (full / free-busy-redacted / omit), deny-by-default for unknown zones.
    ///
    /// For RSVPs (kind 31925) the target event's zone AND venue are resolved from
    /// the STORED referenced event (never from an author-mirrored tag on the RSVP,
    /// which is spoofable with the gate removed). The RSVP is served only when the
    /// viewer's tier for the target is `Full` — an RSVP leaks participants, so a
    /// free/busy tier omits it. If the target cannot be resolved, the RSVP is
    /// served only to admin or the RSVP's owner (deny-by-default).
    async fn project_calendar_for_viewer(
        &self,
        event: &NostrEvent,
        session_pubkey: &Option<String>,
        viewer_cohorts: &[String],
        viewer_is_admin: bool,
        _zones: &ZoneConfig,
    ) -> Option<NostrEvent> {
        let is_owner = session_pubkey
            .as_deref()
            .map(|pk| pk == event.pubkey)
            .unwrap_or(false);

        // RSVPs: the TARGET event's tier decides. Resolve zone + venue from the
        // stored referenced event (spoof-resistant). Serve only on a Full tier;
        // a FreeBusy/Omit tier would leak the participant list.
        if event.kind == KIND_CALENDAR_RSVP {
            let Some((zone, venue)) = self.resolve_rsvp_target(event).await else {
                // Target unresolvable: deny by default, admin/owner only.
                return if viewer_is_admin || is_owner {
                    Some(event.clone())
                } else {
                    None
                };
            };
            let tier = calendar_projection::project_tier(
                viewer_cohorts,
                &zone,
                venue.as_deref(),
                is_owner,
                viewer_is_admin,
            );
            return match tier {
                calendar_projection::Projection::Full => Some(event.clone()),
                // FreeBusy or Omit ⇒ withhold the RSVP entirely (it would leak
                // participation in an event the viewer only sees as a busy block,
                // or not at all).
                _ => None,
            };
        }

        // Calendar events (31922/31923): the projector decides everything.
        calendar_projection::project_calendar_event(
            viewer_cohorts,
            event,
            is_owner,
            viewer_is_admin,
        )
    }

    /// Resolve the owning zone slug AND venue of a calendar RSVP's TARGET event by
    /// reading the referenced event's stored `zone`/`venue` tags from D1. The RSVP
    /// references its target via an `e` (event id) tag.
    ///
    /// SECURITY: the target's zone/venue are read from the STORED event, never
    /// from any tag the RSVP author mirrored onto the RSVP itself — with the read
    /// gate removed, an author-mirrored `zone=public` on an RSVP targeting a
    /// family event would otherwise leak that event. Returns `None` when the
    /// target cannot be resolved.
    async fn resolve_rsvp_target(&self, rsvp: &NostrEvent) -> Option<(String, Option<String>)> {
        self.rsvp_target(rsvp).await.ok().flatten()
    }

    /// [`Self::resolve_rsvp_target`], with a failed lookup kept apart as `Err`.
    async fn rsvp_target(&self, rsvp: &NostrEvent) -> Result<Answered, ()> {
        let db = self.env.d1("DB").map_err(|_| ())?;

        #[derive(serde::Deserialize)]
        struct TagsRow {
            tags: String,
        }

        // Look up the referenced calendar event and read its zone + venue tags.
        let Some(target_id) = filter::tag_value(rsvp, "e") else {
            return Ok(None);
        };
        let stmt = db.prepare("SELECT tags FROM events WHERE id = ?1 LIMIT 1");
        let row = stmt
            .bind(&[JsValue::from_str(&target_id)])
            .map_err(|_| ())?
            .first::<TagsRow>(None)
            .await
            .map_err(|_| ())?;
        let tags: Vec<Vec<String>> = row
            .and_then(|row| serde_json::from_str(&row.tags).ok())
            .unwrap_or_default();
        Ok(zone_and_venue(&tags))
    }

    /// A REQ refused with CLOSED ends its id: a pending REQ for it must not
    /// store afterwards, and a subscription it held under that id stops (the
    /// client was just told it is closed).
    pub(crate) fn end_sub_id(&self, session_id: u64, sub_id: &str) {
        self.pending_reqs.borrow_mut().cancel(session_id, sub_id);
        if let Some(s) = self.sessions.borrow_mut().get_mut(&session_id) {
            s.subscriptions.remove(sub_id);
        }
    }

    pub(crate) async fn handle_close(&self, session_id: u64, sub_id: &str) {
        // A REQ for this id still awaiting must not store it afterwards.
        self.pending_reqs.borrow_mut().cancel(session_id, sub_id);
        {
            let mut sessions = self.sessions.borrow_mut();
            if let Some(session) = sessions.get_mut(&session_id) {
                session.subscriptions.remove(sub_id);
            }
        }

        // Persist updated subscriptions to DO storage
        self.save_subscriptions(session_id).await;
    }
}

// ---------------------------------------------------------------------------
// NIP-42: AUTH challenge/response
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Handle an AUTH response from a client (kind 22242 event).
    ///
    /// Verification (kind, Schnorr signature, challenge match, relay-URL match,
    /// created_at skew) is delegated to the pure [`nip42::evaluate_auth_event`]
    /// so the full verdict table is unit-testable without a DO; this method only
    /// performs the side effects (mark session authed + persist for hibernation).
    pub(crate) async fn handle_auth(&self, session_id: u64, ws: &WebSocket, event: NostrEvent) {
        // The exact challenge THIS session was issued (None if the session is
        // gone — which can never match, so verification rejects).
        let expected_challenge = {
            let sessions = self.sessions.borrow();
            sessions.get(&session_id).map(|s| s.challenge.clone())
        };
        let allowed = nip42::allowed_relay_urls(
            self.relay_url_var().as_deref(),
            self.relay_url_aliases().as_deref(),
        );
        // Loud when unconfigured: in nip42 mode an empty allowlist refuses every
        // AUTH, so no client can authenticate. Operators must set RELAY_URL
        // before deploy.
        nip42::warn_if_relay_url_unconfigured(self.auth_mode(), &allowed);
        let now = auth::js_now_secs();

        match nip42::evaluate_auth_event(
            &event,
            expected_challenge.as_deref(),
            &allowed,
            now,
            nip42::AUTH_MAX_SKEW_SECS,
        ) {
            nip42::AuthVerdict::Ok(pubkey) => {
                // Mark session as authenticated.
                {
                    let mut sessions = self.sessions.borrow_mut();
                    if let Some(session) = sessions.get_mut(&session_id) {
                        session.authed_pubkey = Some(pubkey.clone());
                    }
                }
                // Persist auth state to DO storage so it survives hibernation.
                self.save_auth(session_id, &pubkey).await;
                Self::send_ok(ws, &event.id, true, "");
            }
            nip42::AuthVerdict::Rejected(reason) => {
                Self::send_ok(ws, &event.id, false, reason);
            }
        }
    }
}

#[async_trait::async_trait(?Send)]
impl crate::recipient_keys::RecipientIo for NostrRelayDO {
    async fn is_epoch_key(&self, key: &str) -> bool {
        self.cached_epoch_zone(key).await.is_some()
    }

    async fn registration(&self, key: &str) -> Option<crate::recipient_keys::KeyRow> {
        self.cached_recipient_row(key).await
    }

    async fn is_member(&self, pubkey: &str) -> bool {
        self.is_whitelisted(pubkey).await
    }
}

// ---------------------------------------------------------------------------
// Shared read-authorization (REQ / COUNT / live broadcast)
// ---------------------------------------------------------------------------

/// Resolved read scope for one viewer (session). Computed once per REQ/COUNT,
/// or once per candidate session on the broadcast path, then reused for every
/// event so the three read paths apply identical zone/cohort gating.
pub(crate) struct ViewerContext {
    pub session_pubkey: Option<String>,
    pub access_pubkey: Option<String>,
    pub is_admin: bool,
    pub viewer_cohorts: Vec<String>,
    pub viewer_is_admin: bool,
    /// Phase 2: the session's registered inbox keys (empty when the feature is
    /// off). Lets a kind-1059 addressed to one of them pass the protected-kind
    /// gate for the owner's session.
    pub recipient_keys: Vec<String>,
    /// Whether they are an admin in good standing, once that was asked
    /// ([`NostrRelayDO::reads_reports`]).
    pub reads_reports: std::cell::OnceCell<bool>,
}

/// What the viewer of `ctx` may read, for the statement that reads it: the rules
/// `authorize_event` and the gift wrap gate decide by.
pub(crate) fn readable_by(
    ctx: &ViewerContext,
    zones: &ZoneConfig,
    read_set: Option<&[String]>,
    mode: AuthMode,
    reads_reports: bool,
) -> Readable {
    let session = ctx.session_pubkey.clone();
    let keys = [&ctx.session_pubkey, &ctx.access_pubkey];
    // Both gates have a say: the wrap is for a key of the read set, and that key
    // is the session's or one of its inbox keys.
    let own = session.iter().chain(&ctx.recipient_keys);
    let wrap_keys = own
        .filter(|k| match read_set {
            Some(set) => crate::recipient_keys::set_contains(set, k),
            None => session.as_ref() == Some(*k),
        })
        .cloned()
        .collect();
    Readable {
        own_keys: keys.into_iter().flatten().cloned().collect(),
        wrap_keys,
        reads_reports,
        reads_moderation: Readable::moderation_is_open(mode, session.is_some()),
        channels: Channels::of(zones, &ctx.viewer_cohorts, ctx.viewer_is_admin),
        session,
    }
}

/// Per-event read decision shared by every read path.
pub(crate) enum ReadDecision {
    /// Deliver the event verbatim.
    Deliver,
    /// Deliver this calendar-projected / redacted replacement instead.
    DeliverAs(NostrEvent),
    /// Withhold the event from this viewer (zone/cohort/projection denial).
    Withhold,
}

/// The read decision for channel-scoped content (kind 40/41/42) in a channel
/// bound to `zone` (`None`: the channel is not bound to a zone, so it is
/// unscoped, public read). This is the whole channel branch of
/// `authorize_event`, factored out so COUNT can apply it once per channel and
/// tests can pin it:
///
/// - admins and members of the zone read everything;
/// - for a non-member, kind-40 definitions and kind-41 metadata are served
///   only when the zone's definitions are visible (Locked/Public tiles);
/// - kind-42 content is withheld from non-members of Locked/Hidden zones.
///
/// ADR-2018: membership comes from the cohorts already resolved into `ctx`;
/// `zone_read_permitted` is the same rule `trust::has_zone_access` applies.
pub(crate) fn channel_read_decision_for(
    kind: u64,
    lookup: &Result<Option<String>, trust::ZoneLookupError>,
    zones: &ZoneConfig,
    ctx: &ViewerContext,
) -> ReadDecision {
    match lookup {
        // F3: an unanswered zone lookup withholds (fail closed). "No zone"
        // is only ever a successful lookup that found no row.
        Err(_) => ReadDecision::Withhold,
        Ok(zone) => channel_read_decision(kind, zone.as_deref(), zones, ctx),
    }
}

/// Kinds whose visibility follows the message they reference (security
/// review F4): NIP-25 reactions (7), NIP-22 comments (1111) and NIP-56
/// reports (1984). They name their target in `e`/`E` tags, and a reaction,
/// comment or report on an encrypted-zone post was served to anyone.
pub(crate) fn is_reference_kind(kind: u64) -> bool {
    matches!(kind, 7 | 1111 | 1984)
}

/// The stored event with id `?1`.
pub(crate) const TARGET_BY_ID_SQL: &str =
    "SELECT id, pubkey, created_at, kind, tags, content, sig FROM events WHERE id = ?1";

/// Sealed envelopes wrapping the original whose id is `?1`, by their whole
/// wire shape (kind 42, a well-formed `sealed` tag naming `?1` with a decimal
/// version, a `zk` tag) and a TRUSTED sealer. A bare `sealed` tag on any other
/// event never matches (review finding 1; mirrors `SEALED_ENVELOPES_FOR_SQL`).
///
/// A sealer is trusted when it is (a) a current whitelist admin, (b) an
/// `old_pubkey` in `pubkey_aliases` whose `new_pubkey` is a current admin (one
/// hop; only admins create aliases, and the successor must still be an admin,
/// so an alias can never vouch for a non-admin's key), or (c) listed in
/// `?2`, a JSON array of lowercase hex keys from the `TRUSTED_SEALERS`
/// operator variable (retired sealers, see [`parse_trusted_sealers`]).
///
/// This widens READ-side target resolution only (replying to, or reacting to,
/// an old topic). INGEST stays strict: `sealed_write_rejection` still admits
/// envelopes from current admins alone, and moderator deletion of envelopes
/// still requires a current admin author.
///
/// `CROSS JOIN` fixes the order of the tables and `INDEXED BY` the index each is
/// read through, so the cost is that of the posts found whatever the planner's
/// statistics say: taken on a nearly empty relay, they have SQLite walk every
/// post (`index_choice_tests`). `w` is a table without statistics, which keeps
/// SQLite from first reading every post into a Bloom filter. The indexes named
/// come with the tables themselves (migrations 0004 and 0009).
pub(crate) const SEALED_TARGET_SQL: &str =
    "SELECT s.id AS id, s.pubkey AS pubkey, s.created_at AS created_at, \
     s.kind AS kind, s.tags AS tags, s.content AS content, s.sig AS sig \
     FROM (SELECT ?1 AS value) w \
       CROSS JOIN event_tags t INDEXED BY idx_event_tags_lookup \
       CROSS JOIN events s INDEXED BY sqlite_autoindex_events_1 \
     WHERE t.name = 'sealed' AND t.value = w.value AND s.id = t.event_id AND s.kind = 42 \
       AND EXISTS (SELECT 1 FROM json_each(s.tags) st \
                   WHERE json_extract(st.value, '$[0]') = 'sealed' \
                     AND json_extract(st.value, '$[1]') = ?1 \
                     AND json_type(st.value, '$[2]') = 'text' \
                     AND json_extract(st.value, '$[2]') <> '' \
                     AND json_extract(st.value, '$[2]') NOT GLOB '*[^0-9]*') \
       AND EXISTS (SELECT 1 FROM event_tags z INDEXED BY idx_event_tags_event \
                   WHERE z.event_id = s.id AND z.name = 'zk') \
       AND (s.pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1) \
            OR s.pubkey IN (SELECT a.old_pubkey FROM pubkey_aliases a \
                            WHERE a.new_pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1)) \
            OR s.pubkey IN (SELECT value FROM json_each(?2)))";

/// The most keys `TRUSTED_SEALERS` may name; the rest are ignored.
pub(crate) const MAX_TRUSTED_SEALERS: usize = 16;

/// Parse the `TRUSTED_SEALERS` operator variable: comma- or whitespace-
/// separated 64-character hex keys, lowercased, deduplicated, at most
/// [`MAX_TRUSTED_SEALERS`]. Anything that is not a canonical key is dropped
/// (a typo trusts nobody), and an unset variable trusts nobody.
pub(crate) fn parse_trusted_sealers(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let k = tok.trim().to_ascii_lowercase();
        if k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()) && !out.contains(&k) {
            out.push(k);
            if out.len() == MAX_TRUSTED_SEALERS {
                break;
            }
        }
    }
    out
}

/// The most targets one reference-kind event may name, which bounds the lookups
/// per event. One that names more is refused, and read as one whose target is
/// unknown.
pub(crate) const MAX_REFERENCE_TARGETS: usize = 8;

/// What a tag's value names, and whether that is an address. An id is
/// lower-cased; of an address only the author is, since its `d` is compared
/// exactly. Anything else with a colon is kept as it is and names nothing.
fn named_target(value: &str) -> (String, bool) {
    if !value.contains(':') {
        return (value.to_ascii_lowercase(), false);
    }
    if let [kind, author, d] = value.splitn(3, ':').collect::<Vec<_>>()[..] {
        let address = format!("{kind}:{}:{d}", author.to_ascii_lowercase());
        if address_of(&address).is_some() {
            return (address, true);
        }
    }
    (value.to_string(), false)
}

/// What a reference-kind event names: the value of every `e`, `E`, `q`, `a` and
/// `A` tag, an event id or an address ([`named_target`]), and the address in a
/// `board` tag, each once (NIP-25 puts the target last, NIP-22 the root in `E`
/// or `A` and the parent in `e` or `a`, NIP-18 a quote in `q`, NIP-56 the
/// reported event in `e`; gating on all of them is never weaker than on any
/// one). A value that is neither names something unknown.
pub(crate) fn reference_targets(event: &NostrEvent) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in &event.tags {
        let [name, value, ..] = t.as_slice() else {
            continue;
        };
        let (target, address) = named_target(value);
        let names = match name.as_str() {
            "e" | "E" | "q" | "a" | "A" => !value.is_empty(),
            "board" => address,
            _ => false,
        };
        if names && !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// Where a reference-kind event's targets live, as far as reading goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RefScope {
    /// No target, or every target is stored and open to everyone.
    Unscoped,
    /// The zones the targets are in, and whom protected ones are for (each must
    /// be readable).
    Within(Vec<Limit>),
    /// A target is not stored, or is itself for its author and admins only, or
    /// there are too many targets: gated (F4, fail closed). Read by the author
    /// only, written about by nobody.
    Unknown,
    /// A lookup failed, so nothing is known about the targets: as
    /// [`RefScope::Unknown`], but the write can be tried again.
    Unavailable,
}

/// Where `targets` live together, from the places each is in and the zone of
/// each channel. Every target counts: one that is unknown never hides another
/// whose lookup failed, and is never passed over because another is known.
pub(crate) async fn scope_of_targets<E>(
    targets: &[String],
    places_of: impl AsyncFn(&str) -> Placement,
    zone_of: impl AsyncFn(&str) -> Result<Option<String>, E>,
) -> RefScope {
    if targets.is_empty() {
        return RefScope::Unscoped;
    }
    if targets.len() > MAX_REFERENCE_TARGETS {
        return RefScope::Unknown;
    }
    let mut unknown = false;
    let mut limits: Vec<Limit> = Vec::new();
    for target in targets {
        let places = match places_of(target).await {
            Ok(places) => places,
            Err(TargetLookupError::Missing) => {
                unknown = true;
                continue;
            }
            Err(TargetLookupError::Unavailable) => return RefScope::Unavailable,
        };
        for place in places {
            let limit = match place {
                Place::Channel(channel) => match zone_of(&channel).await {
                    Ok(Some(zone)) => Limit::from(zone.as_str()),
                    Ok(None) => continue,
                    Err(_) => return RefScope::Unavailable,
                },
                Place::Within(limit) => limit,
                Place::Hidden => {
                    unknown = true;
                    continue;
                }
            };
            if !limits.contains(&limit) {
                limits.push(limit);
            }
        }
    }
    if unknown {
        RefScope::Unknown
    } else if limits.is_empty() {
        RefScope::Unscoped
    } else {
        RefScope::Within(limits)
    }
}

/// Refusal of a reaction, comment or report about something the relay does not
/// have, or has for others only.
pub(crate) const REFERENCE_UNKNOWN_REFUSAL: &str = "blocked: referenced event unknown";

/// Refusal of a reaction, comment or report whose target could not be looked
/// up. Admins are refused too: the target may be in an encrypted zone, which
/// takes no readable comment from anyone.
pub(crate) const REFERENCE_LOOKUP_REFUSAL: &str =
    "error: could not check the referenced event, try again";

/// The read decision for a reference-kind event given where its targets
/// live: unscoped is delivered; zone targets need read access to every zone
/// (the kind-42 rule, `channel_read_decision`), and a calendar event must be
/// shown in full; a private message must be to or from the reader, admin or not,
/// and a moderation event takes whoever may read it. About a target that is
/// unknown, or could not be looked up, nobody can say whom it was for: it may
/// have been a private message. So the reference is served to its author only.
/// (Reports are kept to their writer and the admins before this is asked.)
pub(crate) fn reference_read_decision(
    scope: &RefScope,
    zones: &ZoneConfig,
    ctx: &ViewerContext,
    is_author: bool,
) -> ReadDecision {
    match scope {
        RefScope::Unscoped => ReadDecision::Deliver,
        RefScope::Unknown | RefScope::Unavailable => {
            if is_author {
                ReadDecision::Deliver
            } else {
                ReadDecision::Withhold
            }
        }
        RefScope::Within(limits) => {
            let reader = Person {
                pubkey: ctx.session_pubkey.as_deref(),
                inbox_keys: &ctx.recipient_keys,
                cohorts: &ctx.viewer_cohorts,
                is_admin: ctx.is_admin || ctx.viewer_is_admin,
            };
            if limits.iter().all(|limit| {
                limit.shown_to(&reader, |zone| {
                    matches!(
                        channel_read_decision(42, Some(zone), zones, ctx),
                        ReadDecision::Deliver
                    )
                })
            }) {
                ReadDecision::Deliver
            } else {
                ReadDecision::Withhold
            }
        }
    }
}

/// Why a reference-kind write is refused to someone who may not see all it
/// names. Not stored, for others only, and in a zone the writer cannot read
/// are one refusal, so that it never says which. Only a failed lookup differs.
///
/// Admins pass the zone's access check and no other, as for kind 42: an unknown
/// target may be in an encrypted zone, and others' private messages are not
/// theirs to read.
pub(crate) fn reference_unseen(
    scope: &RefScope,
    is_admin: bool,
    can_read: impl Fn(&Limit) -> bool,
) -> Option<&'static str> {
    let seen = |limit: &Limit| (is_admin && matches!(limit, Limit::Zone(_))) || can_read(limit);
    match scope {
        RefScope::Unscoped => None,
        RefScope::Unavailable => Some(REFERENCE_LOOKUP_REFUSAL),
        RefScope::Unknown => Some(REFERENCE_UNKNOWN_REFUSAL),
        RefScope::Within(limits) => (!limits.iter().all(seen)).then_some(REFERENCE_UNKNOWN_REFUSAL),
    }
}

/// Why a reference-kind write is refused, if it is: something it names is not
/// there for the writer ([`reference_unseen`], first, so that nothing below is
/// said of it), is in a zone the author may not write, or is in an encrypted
/// zone (which stores no readable text) and the event is a plaintext comment
/// (kind 1111). What only quotes a card takes read access to its zone, and so
/// does a report: a read-only member of a zone can still flag abuse in it
/// (finding 5).
pub(crate) fn reference_write_rejection(
    scope: &RefScope,
    kind: u64,
    is_admin: bool,
    can_read: impl Fn(&Limit) -> bool,
    can_write: impl Fn(&str) -> bool,
    encrypted: impl Fn(&str) -> bool,
    is_ciphertext: impl Fn(&str) -> bool,
) -> Option<&'static str> {
    if let Some(reason) = reference_unseen(scope, is_admin, can_read) {
        return Some(reason);
    }
    let RefScope::Within(limits) = scope else {
        return None;
    };
    for limit in limits {
        let Limit::Zone(z) = limit else {
            continue;
        };
        let takes_writing = kind != 1984 && z.rule != ZoneRule::Quote;
        if takes_writing && !is_admin && !can_write(&z.zone) {
            return Some("zone access denied");
        }
        if kind == 1111 && encrypted(&z.zone) && !is_ciphertext(&z.zone) {
            return Some("blocked: encrypted zone requires zone-key ciphertext");
        }
    }
    None
}

impl Stored for NostrRelayDO {
    async fn behind(&self, target: &str) -> Result<Vec<NostrEvent>, TargetLookupError> {
        let found = self.lookup_target_events(target).await;
        // An address can be guessed. What is stored at one of these takes a
        // further lookup, so nothing there takes one too: the time to refuse
        // says no more than the refusal.
        if matches!(found, Err(TargetLookupError::Missing)) {
            if let Some(at) = address_of(target) {
                if matches!(at.kind, 30302 | 31402 | 31403 | 38000 | KIND_CALENDAR_RSVP) {
                    let _ = self.kanban_board_event(at.pubkey, at.d).await;
                }
            }
        }
        found
    }

    async fn audience(&self, event: &NostrEvent) -> Result<Option<kanban_zone::Readers>, ()> {
        self.kanban_audience(event).await
    }

    async fn answered(&self, answer: &NostrEvent) -> Result<Answered, ()> {
        self.rsvp_target(answer).await
    }

    fn mode(&self) -> AuthMode {
        self.auth_mode()
    }
}

/// The channel a stored target event belongs to (`None`: not
/// channel-scoped): a kind-40 is its own channel, kind 41/42 name theirs
/// through the root-marked tag.
pub(crate) fn stored_target_channel(target: &NostrEvent) -> Option<String> {
    filter::zone_channel_id(target)
}

/// Why a kind-42 write is refused on its placement (security review F2), if
/// it is. `channel_known` is the stored-event lookup of the channel tag's
/// target (a kind-40 resolves to its own id); `reply_target` that of the
/// reply topic, when the event replies to one (`Ok(Some(c))`: stored, in
/// channel `c`). Unknown targets and failed lookups refuse (fail closed); only
/// the second can be tried again.
pub(crate) fn channel_write_rejection(
    channel_id: &str,
    channel_known: &Result<Vec<String>, TargetLookupError>,
    reply_target: Option<&Result<Vec<String>, TargetLookupError>>,
) -> Option<&'static str> {
    // A stored kind-40 resolves to exactly its own id.
    match channel_known {
        Ok(cs) if cs.len() == 1 && cs[0] == channel_id => {}
        Err(TargetLookupError::Unavailable) => {
            return Some("error: channel lookup failed, try again")
        }
        _ => return Some("invalid: channel is not a known channel"),
    }
    match reply_target {
        None => None,
        Some(Ok(cs)) if !cs.is_empty() && cs.iter().all(|c| c == channel_id) => None,
        Some(Err(TargetLookupError::Unavailable)) => {
            Some("error: reply target lookup failed, try again")
        }
        Some(_) => Some("invalid: reply target is not a message in this channel"),
    }
}

/// The post a kind-42 edits: its first `e` tag marked `edit`
/// (`["e", <target>, <relay>, "edit"]`), lowercased.
pub(crate) fn edit_target_of(event: &NostrEvent) -> Option<String> {
    event
        .tags
        .iter()
        .find(|t| t.len() >= 4 && t[0] == "e" && t[3] == "edit")
        .map(|t| t[1].to_ascii_lowercase())
}

/// Refusal for a kind-41 whose channel is not a stored kind-40 with exactly
/// that id; a lookup that could not be answered is retryable.
pub(crate) fn channel_known_rejection(
    known: &Result<(), TargetLookupError>,
) -> Option<&'static str> {
    match known {
        Ok(()) => None,
        Err(TargetLookupError::Unavailable) => Some("error: channel lookup failed, try again"),
        Err(TargetLookupError::Missing) => Some("invalid: channel is not a known channel"),
    }
}

/// Why a stored-target lookup returned nothing usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetLookupError {
    /// Nothing usable is stored under the id (absent, ambiguous, or not a
    /// channel message).
    Missing,
    /// D1 could not answer.
    Unavailable,
}

/// Refusal for a kind-42 edit whose target is not a stored message of
/// `channel_id`. Channel values compare case-insensitively (the channel id
/// itself was already matched exactly), so a legacy post whose root tag is
/// upper-case is still editable. A failed lookup refuses with a retryable
/// reason.
pub(crate) fn edit_target_rejection(
    channel_id: &str,
    target_channels: &Result<Vec<String>, TargetLookupError>,
) -> Option<&'static str> {
    match target_channels {
        Ok(cs) if !cs.is_empty() && cs.iter().all(|c| c.eq_ignore_ascii_case(channel_id)) => None,
        Err(TargetLookupError::Unavailable) => Some("error: edit target lookup failed, try again"),
        _ => Some("invalid: edit target is not a message in this channel"),
    }
}

/// ADR-2037: whether an event targeting messages in channels pinned to
/// `pinned` zones carries a `zk` tag naming any other zone.
pub(crate) fn pinned_foreign_zk(pinned: &[String], tags: &[Vec<String>]) -> bool {
    pinned
        .iter()
        .any(|p| crate::zone_config::zk_names_other_zone(p, tags))
}

/// The zone gate on a non-admin's kind-41 (channel metadata) once the
/// channel's zone is resolved: refused when the lookup failed, or when the
/// channel has a zone the author may not write. An unscoped channel (no pin,
/// no `channel_zones` row) is gated by trust level alone, as before.
pub(crate) fn channel_metadata_zone_rejection(
    zone: &Result<Option<String>, &'static str>,
    may_write: bool,
) -> Option<&'static str> {
    match zone {
        Err(reason) => Some(reason),
        Ok(Some(_)) if !may_write => Some("zone access denied"),
        Ok(_) => None,
    }
}

/// OK reason for a kind-42 into a pinned channel whose `zk` names another
/// zone (ADR-2037): the client encrypted for the zone the channel used to be in.
pub(crate) const PINNED_FOREIGN_ZK_REASON: &str =
    "blocked: this channel belongs to another zone now; reload and post again";

/// The zone a write is gated by, or the rejection when the lookup could not
/// be answered (F3: a write is never treated as going to an unscoped channel
/// because D1 failed).
pub(crate) fn zone_for_write(
    lookup: Result<Option<String>, trust::ZoneLookupError>,
) -> Result<Option<String>, &'static str> {
    lookup.map_err(|_| "error: zone lookup failed, try again")
}

/// [`channel_read_decision_for`] once the lookup has answered.
pub(crate) fn channel_read_decision(
    kind: u64,
    zone: Option<&str>,
    zones: &ZoneConfig,
    ctx: &ViewerContext,
) -> ReadDecision {
    let Some(zone) = zone else {
        // Only a channel EXPLICITLY bound to a zone is read-gated. An
        // undeclared channel is UNSCOPED (public read), mirroring the write
        // path that lets any whitelisted member post to it (Finding-5 fix).
        return ReadDecision::Deliver;
    };
    if ctx.is_admin || zone_read_permitted(zones, zone, ctx) {
        return ReadDecision::Deliver;
    }
    if matches!(kind, 40 | 41) {
        // Channel definition or its metadata update (a rename must agree with
        // the definition the tile shows).
        if zones.defs_visible_to_nonmember(zone) {
            return ReadDecision::Deliver;
        }
        return ReadDecision::Withhold;
    }
    // Channel content (kind-42): withheld from non-members of Locked/Hidden zones.
    ReadDecision::Withhold
}

/// Zone read rule shared by the REQ, COUNT and broadcast gates (ADR-2018).
///
/// Mirrors `trust::has_zone_access` without the D1 read: a public-read zone is
/// open to everyone (including an unauthenticated viewer, whose cohorts are
/// empty); otherwise the viewer needs the whitelist admin flag or one of the
/// zone's required cohorts. Unknown zones deny, as `cohorts_can_read` does.
pub(crate) fn zone_read_permitted(zones: &ZoneConfig, zone: &str, ctx: &ViewerContext) -> bool {
    zones.can_read(zone, &ctx.viewer_cohorts, ctx.viewer_is_admin)
}

impl NostrRelayDO {
    /// NIP-59 kind-1059 (Sealed DM) read gate + mandatory `#p` rewrite.
    ///
    /// If any filter requests kind-1059, the session must be authenticated; each
    /// such filter is rewritten to require `#p == authed pubkey`, preventing a
    /// client from reading another user's sealed DMs. Returns `None` when the
    /// request must be rejected (kind-1059 requested by an unauthenticated
    /// session). Shared by REQ and COUNT so neither can leak DMs.
    #[cfg(test)]
    fn gate_kind_1059_filters(
        filters: Vec<NostrFilter>,
        session_pubkey: &Option<String>,
    ) -> Option<Vec<NostrFilter>> {
        Self::gate_kind_1059_filters_with(filters, session_pubkey, None)
    }

    /// [`Self::gate_kind_1059_filters`] with the recipient-keys switch (Phase 2).
    /// `recipient_keys_on == false` overwrites `#p` with the authed pubkey,
    /// exactly as before. `true` stores the filter as the client sent it: the
    /// stored (and live-broadcast) filter must not depend on a key list that can
    /// be stale or empty at subscribe time, or a key registered a moment later
    /// would sit behind a dead subscription. Isolation is the per-event check
    /// (`gift_wrap_readable_by_any`, first `p` against set A at delivery time).
    pub(crate) fn gate_kind_1059_filters_with(
        filters: Vec<NostrFilter>,
        session_pubkey: &Option<String>,
        read_set: Option<&[String]>,
    ) -> Option<Vec<NostrFilter>> {
        let needs_kind_1059 = filters
            .iter()
            .any(|f| f.kinds.as_ref().is_some_and(|k| k.contains(&1059)));
        if !needs_kind_1059 {
            return Some(filters);
        }
        session_pubkey.as_ref().map(|authed_pk| {
            filters
                .into_iter()
                .map(|mut f| {
                    if f.kinds.as_ref().is_some_and(|k| k.contains(&1059)) {
                        match read_set {
                            None => {
                                f.extra
                                    .insert("#p".to_string(), serde_json::json!([authed_pk]));
                            }
                            // A client-sent `#p` is stored as sent. Without one,
                            // bind to A so the SQL `LIMIT` cannot be spent on
                            // other members' wraps.
                            Some(set) => {
                                f.extra
                                    .entry("#p".to_string())
                                    .or_insert_with(|| serde_json::json!(set));
                            }
                        }
                    }
                    f
                })
                .collect::<Vec<_>>()
        })
    }

    /// Resolve a viewer's effective read scope (ADR-099 device→owner rebinding,
    /// admin status, calendar cohorts). The kind-1059 DM `#p` filter is bound to
    /// the literal `session_pubkey` upstream and deliberately NOT rebound here —
    /// only cohort/zone READ scope is rebound to the owner.
    pub(crate) async fn resolve_viewer_context(
        &self,
        session_pubkey: Option<String>,
    ) -> ViewerContext {
        let access_pubkey: Option<String> = match &session_pubkey {
            Some(pk) => Some(self.reading_principal(pk).await),
            None => None,
        };
        let is_admin = match &access_pubkey {
            Some(pk) => self.admin_cache.is_admin(pk, &self.env).await,
            None => false,
        };
        let (viewer_cohorts, cohort_admin) = match &access_pubkey {
            Some(pk) => self.cached_viewer_cohorts(pk).await,
            None => (Vec::new(), false),
        };
        let viewer_is_admin = is_admin || cohort_admin;
        let mut recipient_keys = match &session_pubkey {
            Some(pk) => self.cached_recipient_keys(pk).await,
            None => Vec::new(),
        };
        // ADR-2028: epoch keys of the viewer's zones read like inbox keys here.
        recipient_keys.extend(self.epoch_read_keys(&session_pubkey).await);
        ViewerContext {
            session_pubkey,
            access_pubkey,
            is_admin,
            viewer_cohorts,
            viewer_is_admin,
            recipient_keys,
            reads_reports: std::cell::OnceCell::new(),
        }
    }

    /// The stored events matching `filters`, for a viewer: what [`Readable`]
    /// keeps from them takes no place under a limit. `read_set`: the keys whose
    /// gift wraps they receive, when that is more than their own.
    async fn events_for(
        &self,
        filters: &[NostrFilter],
        ctx: &ViewerContext,
        zones: &ZoneConfig,
        read_set: Option<&[String]>,
        read: &FilterReads,
    ) -> std::result::Result<Vec<NostrEvent>, String> {
        // An admin's standing is asked for only when there is a report to show.
        // If they turn out not to read it, the answer is read again without.
        let mut viewer = readable_by(ctx, zones, read_set, self.auth_mode(), ctx.is_admin);
        let events = self.query_events_checked(filters, &viewer, read).await?;
        let of_others =
            |e: &NostrEvent| e.kind == KIND_REPORT_NIP56 && !viewer.own_keys.contains(&e.pubkey);
        if !events.iter().any(of_others) || self.reads_reports(ctx).await {
            return Ok(events);
        }
        viewer.reads_reports = false;
        self.query_events_checked(filters, &viewer, read).await
    }

    /// Whether the viewer reads what members report: an admin, and one whom
    /// nothing keeps from an admin's other work. Looked up once for each
    /// [`ViewerContext`], and only when there is a report to show.
    async fn reads_reports(&self, ctx: &ViewerContext) -> bool {
        let Some(key) = ctx.session_pubkey.as_deref().filter(|_| ctx.is_admin) else {
            return false;
        };
        if let Some(known) = ctx.reads_reports.get() {
            return *known;
        }
        let reads = trust::admin_refusal(key, None, &self.env).await.is_none();
        *ctx.reads_reports.get_or_init(|| reads)
    }

    // -----------------------------------------------------------------------
    // ADR-2018: memoised lookups and coalesced activity writes
    // -----------------------------------------------------------------------

    /// `channel_zones` lookup through the 60s per-DO memo. Only a bound zone is
    /// remembered: an unbound channel goes back to D1 every time, so a channel
    /// bound moments after its first read is never served as unscoped.
    /// The zone `channel_id` is bound to, through the 60 s per-DO memo
    /// (bound channels only). `Err` when D1 could not answer: callers fail
    /// closed (see [`trust::ZoneLookupError`]).
    ///
    /// ADR-2037: the zone-config pin in `zones` (the caller's snapshot of
    /// `ZONE_CONFIG`, taken once per REQ, COUNT, broadcast or EVENT) is
    /// consulted first, ahead of both memos, so a pin is never shadowed by a
    /// remembered `channel_zones` answer and a pinned channel resolves while
    /// D1 is down. Pinned answers are not memoised; they cost a scan of the
    /// pin lists and no D1 or JS call.
    pub(crate) async fn cached_channel_zone(
        &self,
        channel_id: &str,
        zones: &ZoneConfig,
    ) -> Result<Option<String>, trust::ZoneLookupError> {
        trust::resolve_channel_zone(zones, channel_id, || self.memoised_channel_zone(channel_id))
            .await
    }

    /// [`Self::cached_channel_zone`] once the pin check found no pin: the
    /// memos, then D1 through [`trust::get_channel_zone`].
    async fn memoised_channel_zone(
        &self,
        channel_id: &str,
    ) -> Result<Option<String>, trust::ZoneLookupError> {
        let now = auth::js_now_secs();
        if let Some(zone) = self.remembered_channel_zone(channel_id, now) {
            return Ok(zone);
        }
        let zone = trust::get_channel_zone(channel_id, &self.env).await?;
        self.remember_channel_zone(channel_id, zone.as_deref(), now);
        Ok(zone)
    }

    /// The zone the memos have for a channel that is not pinned.
    pub(crate) fn remembered_channel_zone(
        &self,
        channel_id: &str,
        now: u64,
    ) -> Option<Option<String>> {
        let zone = self.channel_zone_cache.get(channel_id, now);
        if zone.is_some() {
            return Some(zone);
        }
        // "No zone" is memoised for a few seconds only (review finding 4: a
        // REQ of reactions on public channels re-queried every one), so a new
        // binding takes effect within NEGATIVE_LOOKUP_TTL_SECS.
        let none = self.channel_zone_none_cache.get(channel_id, now);
        none.map(|()| None)
    }

    /// Remember what D1 answered for a channel that is not pinned.
    pub(crate) fn remember_channel_zone(&self, channel_id: &str, zone: Option<&str>, now: u64) {
        match zone {
            Some(z) => self.channel_zone_cache.insert(channel_id, z.into(), now),
            None => self.channel_zone_none_cache.insert(channel_id, (), now),
        }
    }

    /// Where a reference-kind event's targets live (see [`RefScope`]). Each
    /// target is resolved from D1, never from tags the event mirrors (see
    /// [`Self::reference_target_places`]). Lookups fail closed.
    pub(crate) async fn resolve_reference_scope(
        &self,
        event: &NostrEvent,
        zone_cfg: &ZoneConfig,
    ) -> RefScope {
        scope_of_targets(
            &reference_targets(event),
            async |target: &str| self.reference_target_places(target, 1).await,
            async |channel: &str| self.cached_channel_zone(channel, zone_cfg).await,
        )
        .await
    }

    /// The pinned zones (ADR-2037) of the channels a reference-kind event's
    /// targets live in, through the same memoised target lookup as
    /// [`Self::resolve_reference_scope`]. A target that is not stored
    /// contributes nothing here (the scope check decides it separately); one
    /// that could not be looked up refuses the write.
    async fn reference_pinned_zones(
        &self,
        event: &NostrEvent,
        zone_cfg: &ZoneConfig,
    ) -> Result<Vec<String>, &'static str> {
        let mut out: Vec<String> = Vec::new();
        for target in reference_targets(event).iter().take(MAX_REFERENCE_TARGETS) {
            let channels = match self.reference_target_channels(target, 1).await {
                Ok(channels) => channels,
                Err(TargetLookupError::Missing) => continue,
                Err(TargetLookupError::Unavailable) => return Err(REFERENCE_LOOKUP_REFUSAL),
            };
            for channel in channels {
                if let crate::zone_config::ChannelPin::Pinned(z) = zone_cfg.pinned_zone(&channel) {
                    if !out.iter().any(|o| o == z) {
                        out.push(z.to_string());
                    }
                }
            }
        }
        Ok(out)
    }

    /// The stored event(s) `id` names: the latest version when it is an address;
    /// the event with that id if stored; otherwise the sealed envelopes wrapping
    /// an original of that id, matched on the whole envelope shape and an admin
    /// author (never a bare `sealed` tag, which any kind can carry: review
    /// finding 1). `Err` tells "nothing (or more than `MAX_REFERENCE_TARGETS`
    /// envelopes) is stored" from "D1 could not answer"; no caller may take the
    /// second for the first.
    async fn lookup_target_events(&self, id: &str) -> Result<Vec<NostrEvent>, TargetLookupError> {
        use TargetLookupError::Unavailable as U;
        let db = self.env.d1("DB").map_err(|_| U)?;
        let address = address_of(id);
        let (sql, binds) = match &address {
            None => (TARGET_BY_ID_SQL, vec![JsValue::from_str(id)]),
            Some(at) => {
                let (sql, by_d) = address_lookup(at).ok_or(TargetLookupError::Missing)?;
                let mut binds = vec![
                    JsValue::from_f64(at.kind as f64),
                    JsValue::from_str(at.pubkey),
                ];
                if by_d {
                    binds.push(JsValue::from_str(at.d));
                }
                (sql, binds)
            }
        };
        let by_id: Vec<super::storage::EventRow> = db
            .prepare(sql)
            .bind(&binds)
            .map_err(|_| U)?
            .all()
            .await
            .map_err(|_| U)?
            .results()
            .map_err(|_| U)?;
        let found: Vec<NostrEvent> = by_id
            .into_iter()
            .filter_map(super::storage::EventRow::into_nostr_event)
            .collect();
        if !found.is_empty() {
            return Ok(found);
        }
        if address.is_some() {
            return Err(TargetLookupError::Missing);
        }
        let trusted = serde_json::to_string(&parse_trusted_sealers(
            &self
                .env
                .var("TRUSTED_SEALERS")
                .map(|v| v.to_string())
                .unwrap_or_default(),
        ))
        .map_err(|_| U)?;
        let sealed: Vec<super::storage::EventRow> = db
            .prepare(format!(
                "{SEALED_TARGET_SQL} LIMIT {}",
                MAX_REFERENCE_TARGETS + 1
            ))
            .bind(&[JsValue::from_str(id), JsValue::from_str(&trusted)])
            .map_err(|_| U)?
            .all()
            .await
            .map_err(|e| {
                console_error!("encrypted post lookup failed: {e}");
                U
            })?
            .results()
            .map_err(|_| U)?;
        let found: Vec<NostrEvent> = sealed
            .into_iter()
            .filter_map(super::storage::EventRow::into_nostr_event)
            .collect();
        if found.is_empty() || found.len() > MAX_REFERENCE_TARGETS {
            return Err(TargetLookupError::Missing);
        }
        Ok(found)
    }

    /// The channels among [`Self::reference_target_places`].
    pub(crate) async fn reference_target_channels(
        &self,
        id: &str,
        hops: u8,
    ) -> Result<Vec<String>, TargetLookupError> {
        let places = self.reference_target_places(id, hops).await?;
        Ok(places.into_iter().filter_map(Place::into_channel).collect())
    }

    /// The places stored target `id`, an event id or an address, is in ([`resolve`];
    /// empty: stored, in no channel or zone), through the memos: 60 s for a
    /// channel, 5 s for any other place and for what is unknown. A REQ or COUNT
    /// places its whole answer's targets together instead
    /// ([`Self::reference_page`]).
    pub(crate) async fn reference_target_places(&self, id: &str, hops: u8) -> Placement {
        let now = auth::js_now_secs();
        if let Some(answer) = self.ref_memos.get(id, hops, now) {
            return answer;
        }
        let known = |id: &str| self.ref_memos.get(id, 0, now);
        let resolution = resolve(self, id, &known).await;
        self.ref_memos.remember(id, resolution.clone(), now);
        resolution.placement(hops)
    }

    /// Whether `channel_id` is a stored kind-40 with exactly that id, for the
    /// kind-41 gate. A hit in the positive target memo answers at once;
    /// otherwise one D1 read (kind 40 by id: a sealed envelope never stands in
    /// for a channel definition). A found channel that is only that is memoised as
    /// the kind-42 path memoises it (`[channel_id]`); absence and failure never are, so a
    /// D1 failure is never replayed as "not a known channel".
    async fn stored_channel_known(&self, channel_id: &str) -> Result<(), TargetLookupError> {
        use TargetLookupError::Unavailable as U;
        let now = auth::js_now_secs();
        if let Some(hit) = self.ref_memos.direct.get(channel_id, now) {
            return if hit.len() == 1 && hit[0] == channel_id {
                Ok(())
            } else {
                Err(TargetLookupError::Missing)
            };
        }
        let db = self.env.d1("DB").map_err(|_| U)?;
        let row: Option<super::storage::EventRow> = db
            .prepare(format!("{TARGET_BY_ID_SQL} AND kind = 40"))
            .bind(&[JsValue::from_str(channel_id)])
            .map_err(|_| U)?
            .first(None)
            .await
            .map_err(|_| U)?;
        match row.and_then(super::storage::EventRow::into_nostr_event) {
            Some(channel) if channel.id == channel_id => {
                if !has_own_places(&channel) {
                    self.ref_memos
                        .direct
                        .insert(channel_id, vec![channel_id.to_string()], now);
                }
                Ok(())
            }
            _ => Err(TargetLookupError::Missing),
        }
    }

    /// The channels the post an edit targets lives in (stored kind-42 or a
    /// sealed original), with lookup failures kept apart from absence.
    async fn edit_target_channels(&self, target: &str) -> Result<Vec<String>, TargetLookupError> {
        let targets = self.lookup_target_events(target).await?;
        let mut channels: Vec<String> = Vec::new();
        for t in &targets {
            if t.kind != 42 {
                return Err(TargetLookupError::Missing);
            }
            let c = stored_target_channel(t).ok_or(TargetLookupError::Missing)?;
            if !channels.contains(&c) {
                channels.push(c);
            }
        }
        Ok(channels)
    }

    /// Whether the viewer may read the messages of `value`: a channel, or else a
    /// topic, which is read where it is filed. An id that is neither, or that could
    /// not be looked up, is not open.
    async fn count_open(&self, value: &str, zones: &ZoneConfig, ctx: &ViewerContext) -> bool {
        let open = |zone: &Result<Option<String>, trust::ZoneLookupError>| {
            matches!(
                channel_read_decision_for(42, zone, zones, ctx),
                ReadDecision::Deliver
            )
        };
        let zone = self.cached_channel_zone(value, zones).await;
        if !matches!(zone, Ok(None)) {
            return open(&zone);
        }
        let Ok(channels) = self.reference_target_channels(value, 0).await else {
            return false;
        };
        for channel in &channels {
            if !open(&self.cached_channel_zone(channel, zones).await) {
                return false;
            }
        }
        !channels.is_empty()
    }

    /// The channel(s) a reply's topic `root` lives in, for the F2 placement
    /// check: every stored match must be a kind-42 (a live root, or a sealed
    /// envelope wrapping it). `Err` otherwise.
    async fn reply_topic_channels(&self, root: &str) -> Result<Vec<String>, TargetLookupError> {
        let targets = self.lookup_target_events(root).await?;
        if targets.iter().any(|t| t.kind != 42) {
            return Err(TargetLookupError::Missing);
        }
        let mut channels: Vec<String> = Vec::new();
        for t in &targets {
            let c = stored_target_channel(t).ok_or(TargetLookupError::Missing)?;
            if !channels.contains(&c) {
                channels.push(c);
            }
        }
        Ok(channels)
    }

    /// Whitelist `(cohorts, is_admin)` through the 60s per-DO memo. A missing
    /// row is cached as `(vec![], false)` exactly as the D1 path reports it,
    /// so a non-member costs one read a minute rather than one per frame.
    pub(crate) async fn cached_viewer_cohorts(&self, pubkey: &str) -> (Vec<String>, bool) {
        let now = auth::js_now_secs();
        if let Some(hit) = self.cohort_cache.get(pubkey, now) {
            return hit;
        }
        let fresh = Memberships::read(self, pubkey).await;
        fresh.unwrap_or_default()
    }

    /// `device_keys` lookup through the 60s per-DO memo. Both outcomes
    /// are cached: a non-device pubkey is the common case and must not cost a
    /// read per frame. A failed lookup is never remembered.
    pub(crate) async fn cached_device_link(
        &self,
        pubkey: &str,
    ) -> std::result::Result<Option<trust::DeviceLink>, trust::LookupFailed> {
        let now = auth::js_now_secs();
        if let Some(hit) = self.device_link_cache.get(pubkey, now) {
            return Ok(hit);
        }
        let fresh = trust::device_link(pubkey, &self.env).await?;
        self.device_link_cache.insert(pubkey, fresh.clone(), now);
        Ok(fresh)
    }

    /// The gift-wrap recipient gate: [`crate::recipient_keys::admit_recipient`]
    /// with this deployment's flags and D1.
    async fn gift_wrap_recipient_verdict(
        &self,
        event: &NostrEvent,
        is_ingress: bool,
    ) -> std::result::Result<(), &'static str> {
        let flags = crate::recipient_keys::GateFlags {
            recipient_keys: self.recipient_keys_enabled(),
            zone_groups: self.zone_groups_enabled(),
        };
        let recipient = gift_wrap_recipient(event);
        crate::recipient_keys::admit_recipient(self, flags, recipient.as_deref(), is_ingress).await
    }

    /// Phase 2: whether registered recipient keys are honoured
    /// (`RECIPIENT_KEYS_ENABLED`; absent ⇒ off).
    pub(crate) fn recipient_keys_enabled(&self) -> bool {
        crate::switch_on(&self.env, &switches::RECIPIENT_KEYS_ENABLED)
    }

    /// `recipient_keys` registration for `key` through the 60s memo. Both
    /// outcomes are cached; a revoked row is returned as such.
    pub(crate) async fn cached_recipient_row(&self, key: &str) -> Option<(String, bool)> {
        let key = key.to_ascii_lowercase();
        let now = auth::js_now_secs();
        if let Some(hit) = self.recipient_row_cache.get(&key, now) {
            return hit;
        }
        let fresh = match self.env.d1("DB") {
            Ok(db) => crate::recipient_keys::lookup_owner(&db, &key).await,
            Err(_) => None,
        };
        // Cache hits only. A cached miss would keep a key that was registered
        // a moment later on the Unregistered route for up to the TTL, judged
        // by its own whitelist status instead of its owner's. A miss is one
        // indexed D1 read, which is what every unregistered recipient cost
        // before this feature existed.
        if fresh.is_some() {
            self.recipient_row_cache.insert(&key, fresh.clone(), now);
        }
        fresh
    }

    /// `owner`'s unrevoked inbox keys through the 60s memo. Empty when the
    /// feature is off (no D1 read at all).
    pub(crate) async fn cached_recipient_keys(&self, owner: &str) -> Vec<String> {
        if !self.recipient_keys_enabled() {
            return Vec::new();
        }
        let owner = owner.to_ascii_lowercase();
        let now = auth::js_now_secs();
        if let Some(hit) = self.recipient_keys_cache.get(&owner, now) {
            return hit;
        }
        let fresh = match self.env.d1("DB") {
            Ok(db) => crate::recipient_keys::keys_for_owner(&db, &owner).await,
            Err(_) => Vec::new(),
        };
        // Cache non-empty lists only, so a key registered after an empty
        // lookup is readable on the next call, not after the TTL.
        if !fresh.is_empty() {
            self.recipient_keys_cache.insert(&owner, fresh.clone(), now);
        }
        fresh
    }

    /// Set A for a session: its pubkey plus registered inbox keys. `None` when
    /// the feature is off or the session is unauthenticated, so callers keep
    /// today's single-pubkey rule.
    pub(crate) async fn recipient_read_set(
        &self,
        session_pubkey: &Option<String>,
    ) -> Option<Vec<String>> {
        if !self.recipient_keys_enabled() {
            return None;
        }
        let pk = session_pubkey.as_ref()?;
        let extra = self.cached_recipient_keys(pk).await;
        Some(crate::recipient_keys::read_set(pk, &extra))
    }

    /// ADR-2028: whether zone groups are on (`ZONE_GROUPS_ENABLED`; absent
    /// means off).
    pub(crate) fn zone_groups_enabled(&self) -> bool {
        crate::switch_on(&self.env, &switches::ZONE_GROUPS_ENABLED)
    }

    /// Zone of an unrevoked epoch key through the 60s memo (positive only, so a
    /// key registered a moment later is admitted on the next frame).
    pub(crate) async fn cached_epoch_zone(&self, key: &str) -> Option<String> {
        let key = key.to_ascii_lowercase();
        let now = auth::js_now_secs();
        if let Some(hit) = self.epoch_zone_cache.get(&key, now) {
            return Some(hit);
        }
        let db = self.env.d1("DB").ok()?;
        let zone = crate::recipient_keys::epoch_zone(&db, &key).await?;
        self.epoch_zone_cache.insert(&key, zone.clone(), now);
        Some(zone)
    }

    /// The epoch keys a session may read wraps for: those of the zones whose
    /// read rule its owner-rebound cohorts pass. Empty when the feature is off
    /// or the session is unauthenticated. Read paths only: these keys are never
    /// part of the deletion sets, so a cohort member cannot delete a zone's wrap.
    pub(crate) async fn epoch_read_keys(&self, session_pubkey: &Option<String>) -> Vec<String> {
        let Some(pk) = session_pubkey else {
            return Vec::new();
        };
        if !self.zone_groups_enabled() {
            return Vec::new();
        }
        let now = auth::js_now_secs();
        let rows = match self.epoch_rows_cache.get("all", now) {
            Some(r) => r,
            None => {
                let fresh = match self.env.d1("DB") {
                    Ok(db) => crate::recipient_keys::epoch_rows(&db).await,
                    Err(_) => Vec::new(),
                };
                if !fresh.is_empty() {
                    self.epoch_rows_cache.insert("all", fresh.clone(), now);
                }
                fresh
            }
        };
        if rows.is_empty() {
            return Vec::new();
        }
        let access = self.reading_principal(pk).await;
        let (cohorts, cohort_admin) = self.cached_viewer_cohorts(&access).await;
        let is_admin = self.admin_cache.is_admin(&access, &self.env).await || cohort_admin;
        crate::zone_groups::epoch_keys_for_viewer(
            &rows,
            &ZoneConfig::load(&self.env),
            true,
            &cohorts,
            is_admin,
        )
    }

    /// Read set for REQ/COUNT: [`Self::recipient_read_set`] plus the session's
    /// readable epoch keys. `None` only when both are absent, which keeps the
    /// single-pubkey rule.
    pub(crate) async fn wrap_read_set(
        &self,
        session_pubkey: &Option<String>,
    ) -> Option<Vec<String>> {
        let base = self.recipient_read_set(session_pubkey).await;
        let epochs = self.epoch_read_keys(session_pubkey).await;
        if epochs.is_empty() {
            return base;
        }
        let pk = session_pubkey.as_ref()?;
        let mut set = base.unwrap_or_else(|| crate::recipient_keys::read_set(pk, &[]));
        for k in epochs {
            if !crate::recipient_keys::set_contains(&set, &k) {
                set.push(k);
            }
        }
        Some(set)
    }

    /// ADR-2040: the per-zone rotation memo through the 60 s per-DO memo. The
    /// empty state (no epoch, no debt) is cached too. `None` when D1 could not
    /// answer; that failure is remembered for
    /// [`crate::zone_rotation::MEMO_FAILOPEN_TTL_SECS`] so a D1 error does not
    /// put a read on every encrypted-zone write (ADR-2018), and the gates fail
    /// open meanwhile.
    async fn rotation_memo(&self, zone: &str) -> Option<crate::zone_rotation::RotationMemo> {
        let now = auth::js_now_secs();
        if let Some(hit) = self.zone_rotation_cache.get(zone, now) {
            return Some(hit);
        }
        if self.zone_rotation_failopen.get(zone, now).is_some() {
            return None;
        }
        let Some(fresh) = crate::zone_rotation::load_memo(&self.env, zone).await else {
            self.zone_rotation_failopen.insert(zone, (), now);
            return None;
        };
        self.zone_rotation_cache.insert(zone, fresh, now);
        Some(fresh)
    }

    /// ADR-2040 decisions 10 and 11 for a write into `zone`. With
    /// `ZONE_ROTATION_ENABLED` off this returns before touching D1 or the memo.
    /// A zone that is not encrypted, or a memo that cannot be loaded, admits
    /// the write: these gates defend against honest-but-stale clients and must
    /// never take the forum down.
    pub(crate) async fn rotation_gate(
        &self,
        cfg: &ZoneConfig,
        zone: &str,
        tags: &[Vec<String>],
        scope: crate::zone_rotation::GateScope,
    ) -> std::result::Result<(), &'static str> {
        if !crate::zone_rotation::enabled(&self.env) {
            return Ok(());
        }
        let Some(zone_cfg) = cfg.get(zone) else {
            return Ok(());
        };
        if !cfg.is_encrypted(zone) {
            return Ok(());
        }
        let memo = self.rotation_memo(zone).await;
        crate::zone_rotation::gate_verdict(
            true,
            scope,
            zone_cfg,
            memo.as_ref(),
            tags,
            auth::js_now_secs(),
        )
    }

    /// ADR-2028 decisions 4 and 6 for an event bound to `zone`: the `zk` group
    /// hint against the binding, then epoch uniqueness. Every claim is checked
    /// before any is inserted, so a refused event claims nothing.
    pub(crate) async fn zone_group_gate(
        &self,
        zone: &str,
        tags: &[Vec<String>],
    ) -> std::result::Result<(), &'static str> {
        use crate::zone_groups::{
            claim_epoch_key, epoch_verdict, hint_verdict, lookup_epoch_key, lookup_registry_view,
            registry_verdict, zk_claims, EpochAuthority, REASON_EPOCH_UNAVAILABLE,
        };
        let claims = zk_claims(zone, tags);
        if claims.is_empty() {
            return Ok(());
        }
        hint_verdict(true, &ZoneConfig::load(&self.env), zone, &claims)?;
        let db = self.env.d1("DB").map_err(|_| REASON_EPOCH_UNAVAILABLE)?;
        let now = auth::js_now_secs();
        // The owner's registry first: a registered epoch takes only its
        // registered key, and an unregistered one above current + 1 is refused.
        let mut first_writer = Vec::with_capacity(claims.len());
        for c in &claims {
            let view = lookup_registry_view(&db, zone, c.epoch)
                .await
                .map_err(|_| REASON_EPOCH_UNAVAILABLE)?;
            if registry_verdict(&view, c)? == EpochAuthority::FirstWriter {
                first_writer.push(c);
            }
        }
        for c in &first_writer {
            let ck = format!("{zone}/{}", c.epoch);
            let stored = match self.zone_epoch_cache.get(&ck, now) {
                Some(s) => Some(s),
                None => lookup_epoch_key(&db, zone, c.epoch)
                    .await
                    .map_err(|_| REASON_EPOCH_UNAVAILABLE)?,
            };
            epoch_verdict(stored.as_deref(), &c.pubkey)?;
        }
        for c in &first_writer {
            let winner = claim_epoch_key(&db, zone, c.epoch, &c.pubkey, now)
                .await
                .map_err(|_| REASON_EPOCH_UNAVAILABLE)?;
            self.zone_epoch_cache
                .insert(&format!("{zone}/{}", c.epoch), winner.clone(), now);
            epoch_verdict(Some(&winner), &c.pubkey)?;
        }
        Ok(())
    }

    /// Record `delivered` reads for an authed reader and flush the trust ledger
    /// when the [`ActivityLedger`] says the window is due.
    pub(crate) async fn note_read_activity(&self, pubkey: &str, delivered: i32) {
        let now = auth::js_now_secs();
        if let Some(flush) = self.activity.record_read(pubkey, delivered, now) {
            self.flush_activity(pubkey, flush.reads).await;
        }
    }

    /// Record an accepted EVENT from `pubkey` and flush the trust ledger when
    /// the window is due. `posts_created` is incremented by the caller
    /// unconditionally; only the stamp and promotion check are throttled.
    pub(crate) async fn note_write_activity(&self, pubkey: &str) {
        let now = auth::js_now_secs();
        if let Some(flush) = self.activity.record_write(pubkey, now) {
            self.flush_activity(pubkey, flush.reads).await;
        }
    }

    async fn flush_activity(&self, pubkey: &str, reads: i32) {
        trust::increment_posts_read_by(pubkey, reads, &self.env).await;
        trust::update_last_active(pubkey, &self.env).await;
        let _ = trust::check_promotion(pubkey, &self.env).await;
    }

    /// Apply the zone / cohort / NIP-52-calendar read gate to a single event for
    /// one resolved viewer. THE single source of truth for read authorization,
    /// shared by REQ, COUNT, and live broadcast.
    ///
    /// Decision matrix for a NON-member (non-admin), per zone visibility:
    ///   Public : defs + content served to everyone (incl. unauth).
    ///   Locked : defs served (tile renders) but content withheld.
    ///   Hidden : defs AND content omitted.
    /// Members (cohort match) and admins always receive both. NIP-52 calendar
    /// kinds are decided entirely by `project_calendar_for_viewer` (the per-tier
    /// projection IS the access decision), deny-by-default for unknown zones.
    pub(crate) async fn authorize_event(
        &self,
        event: &NostrEvent,
        ctx: &ViewerContext,
        zones: &ZoneConfig,
        page: Option<&ReferencePage>,
    ) -> ReadDecision {
        // Protected kinds first, and per EVENT rather than per filter. The
        // filter-level gates in `handle_req` decide from the kinds a filter
        // NAMES; a filter that omits `kinds` matches every kind while naming
        // none, and so passed both of them. This branch cannot be dodged that
        // way — the kind is a property of the event in hand.
        if nip42::is_protected_read_kind(event.kind) {
            let recipients: Vec<String> = event
                .tags
                .iter()
                .filter(|t| t.len() >= 2 && t[0] == "p")
                .map(|t| t[1].clone())
                .collect();
            if !nip42::protected_read_permitted_with_keys(
                event.kind,
                &event.pubkey,
                &recipients,
                ctx.session_pubkey.as_deref(),
                &ctx.recipient_keys,
                self.auth_mode(),
            ) {
                return ReadDecision::Withhold;
            }
        }

        // An event that quotes a card (agent intents, kanban approval requests
        // and decisions, due dates) is not for anyone who may not read the
        // card's board. Whoever may goes on to the rules of its own kind.
        if let Some(readers) = self.kanban_quote_readers(event).await {
            if !kanban_zone::permits(&readers, event, ctx, zones) {
                return ReadDecision::Withhold;
            }
        }

        if calendar_projection::is_projected_calendar_kind(event.kind) {
            return match self
                .project_calendar_for_viewer(
                    event,
                    &ctx.session_pubkey,
                    &ctx.viewer_cohorts,
                    ctx.viewer_is_admin,
                    zones,
                )
                .await
            {
                Some(out) => ReadDecision::DeliverAs(out),
                None => ReadDecision::Withhold,
            };
        }

        // Kanban boards/cards (30301/30302): binary zone read gate — no
        // free/busy tier. An untagged board is unscoped (served as-is, the
        // calendar posture); a zone-tagged one is served only to the author,
        // admins, and zone members (cohort match or public-read zone). A card
        // outside its board's zone goes to its author and admins only.
        // Deny-by-default for unknown zones, exactly like the projector.
        if nostr_bbs_core::is_kanban_kind(event.kind) {
            let readers = self.kanban_readers(event).await;
            return if kanban_zone::permits(&readers, event, ctx, zones) {
                ReadDecision::Deliver
            } else {
                ReadDecision::Withhold
            };
        }

        // A report is made to the admins, one about a private message too: those
        // in good standing read every report, and of the others only its writer
        // reads it.
        let is_author = ctx.access_pubkey.as_deref() == Some(event.pubkey.as_str())
            || ctx.session_pubkey.as_deref() == Some(event.pubkey.as_str());
        if event.kind == KIND_REPORT_NIP56 {
            if self.reads_reports(ctx).await {
                return ReadDecision::Deliver;
            }
            if !is_author {
                return ReadDecision::Withhold;
            }
        }
        // Reactions and comments, and a report for its writer, follow everything
        // they reference (F4), resolved from D1 by the target's own channel.
        if is_reference_kind(event.kind) {
            let scope = match page {
                Some(page) => page.scope(event, zones).await,
                None => self.resolve_reference_scope(event, zones).await,
            };
            return reference_read_decision(&scope, zones, ctx, is_author);
        }

        // Zone-scoped channel kinds: kind-40 defs (channel id == event id),
        // kind-41 metadata and kind-42 content (channel id == root/first `e` tag).
        let channel_id: Option<String> = filter::zone_channel_id(event);

        if let Some(cid) = channel_id {
            // Only a channel EXPLICITLY bound to a zone is read-gated. An
            // undeclared channel is UNSCOPED (public read), mirroring the write
            // path that lets any whitelisted member post to it — a channel you
            // may post to, you (and everyone) may read. Finding-5 fix: defaulting
            // an undeclared channel to a private "home" zone previously hid every
            // new channel's tile AND messages from all non-admins, including the
            // channel's own author, since "home" is not a configured zone and an
            // unknown zone denies by default.
            //
            // ADR-2018: the zone comes from the per-DO memo and membership is
            // decided from the cohorts already resolved into `ctx` — no D1
            // round-trips per event. `zone_read_permitted` is the same rule
            // `trust::has_zone_access` applies (public read, or whitelist
            // admin, or a required cohort); `ctx.viewer_is_admin` carries the
            // whitelist admin flag that function used to re-read.
            let zone = self.cached_channel_zone(&cid, zones).await;
            return channel_read_decision_for(event.kind, &zone, zones, ctx);
        }

        ReadDecision::Deliver
    }
}

// ---------------------------------------------------------------------------
// NIP-45: COUNT
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Handle a COUNT request: return the number of matching events the session
    /// is AUTHORIZED to read.
    ///
    /// Applies the same read authorization as REQ (kind-1059 auth gate + `#p`
    /// rewrite, then the per-event zone/cohort/calendar gate). Without this,
    /// COUNT is an existence/count oracle that leaks how many sealed DMs a pubkey
    /// has received and message counts for Locked/Hidden zones and gated calendar
    /// events — all of which REQ correctly withholds.
    pub(crate) async fn handle_count(
        &self,
        session_id: u64,
        ip: &str,
        ws: &WebSocket,
        sub_id: &str,
        filters: Vec<NostrFilter>,
    ) {
        // Per-IP rate limit, consistent with the EVENT/REQ paths. COUNT was
        // previously ungated and is an equally cheap way to force unbounded D1
        // scans; gate it identically.
        if !self.check_rate_limit(ip) {
            Self::send_notice(ws, "rate limit exceeded");
            return;
        }

        let session_pubkey = {
            let sessions = self.sessions.borrow();
            sessions
                .get(&session_id)
                .and_then(|s| s.authed_pubkey.clone())
        };

        // PRD-010 G4: protected-kind reads require auth (nip42 mode). A COUNT is
        // an existence/count oracle, so an unauthenticated protected-kind COUNT
        // returns 0 rather than a real tally — mirroring the REQ CLOSED
        // rejection so the two read paths never diverge on what leaks.
        if nip42::protected_read_blocked(&filters, session_pubkey.is_some(), self.auth_mode()) {
            Self::send_count(ws, sub_id, 0);
            return;
        }

        // kind-1059 gate identical to REQ; deny-by-default → count 0 on reject.
        let read_set = self.wrap_read_set(&session_pubkey).await;
        let filters = match Self::gate_kind_1059_filters_with(
            filters,
            &session_pubkey,
            read_set.as_deref(),
        ) {
            Some(f) => f,
            None => {
                Self::send_count(ws, sub_id, 0);
                return;
            }
        };

        let zones = ZoneConfig::load(&self.env);
        let ctx = self.resolve_viewer_context(session_pubkey.clone()).await;

        // Fast path for one channel's or one topic's messages
        // (`{"kinds":[42],"#e":[value]}`), which the forum asks for every
        // section's and topic's true total. The generic path below
        // materialises every match and is capped at the filter's `limit`
        // (500 by default), so it cannot report a large channel. Here SQL
        // groups the matches without an expiration tag by each event's OWN
        // channel (root-marked `e` tag, else the first), and each group gets
        // one read decision, `channel_read_decision` on that channel's zone:
        // exactly what `authorize_event` decides per event. The `#e` value
        // itself never selects a zone, so a topic root (which has no
        // channel_zones row) cannot open its replies. Expiring events go
        // through the per-event path as before.
        // Admin Overview "Messages"/"Channels": every kind-42 (or kind-40) the
        // relay holds, no `#e`.
        // An administrator reads every zone, so no per-zone decision exists
        // to apply and one aggregate is exact (the generic path below stops
        // at the filter's row limit and reported 500 for a large relay).
        // Strictly gated on a real whitelist admin (`ctx.is_admin`, not the
        // zone-scoped `viewer_is_admin`): a non-admin keeps the zone-gated,
        // row-capped generic path. One aggregate statement, so it is as
        // bounded as the per-channel fast path, and COUNT stays behind the
        // per-IP rate limit above.
        if ctx.is_admin {
            if let Some((kind, since, until)) = filter::admin_global_count_target(&filters) {
                if let Some((mut count, exceptions, cut)) =
                    self.count_admin_kind(kind, since, until).await
                {
                    // Expiring events (rare) that have not expired are
                    // read-authorised per event.
                    for event in &exceptions {
                        if matches!(
                            self.authorize_event(event, &ctx, &zones, None).await,
                            ReadDecision::Deliver | ReadDecision::DeliverAs(_)
                        ) {
                            count += 1;
                        }
                    }
                    Self::send(ws, &count_answer(sub_id, count, cut));
                    return;
                }
            }
        }

        let reads = FilterReads::default();
        let mut tab = None;
        if let Some((value, since, until)) = filter::channel_count_target(&filters) {
            let Ok(begun) = self.follow_ups.tab(ip) else {
                Self::send_closed(ws, sub_id, FOLLOW_UPS_SPENT);
                return;
            };
            let refusal = |stop: Stop| {
                match stop {
                    Stop::Spent => return FOLLOW_UPS_SPENT,
                    Stop::Failed(e) => console_error!("COUNT {sub_id}: {e}"),
                }
                COUNT_BUSY_REASON
            };
            // Whether the channel asked about, or the one the topic is filed in, is
            // open to the viewer comes before any counting: a first count of all
            // there is takes longer the more there is, and can end in "busy".
            let open = self.count_open(&value, &zones, &ctx).await;
            if !open {
                begun.close();
            }
            let cached = match self
                .count_channel_messages_cached(&begun, &value, open, since, until)
                .await
            {
                Ok(c) => c,
                Err(stop) => {
                    // No count rather than a wrong one, and no heavier
                    // generic retry while D1 is struggling.
                    Self::send_closed(ws, sub_id, refusal(stop));
                    return;
                }
            };
            if let MessageCount::Spread = cached {
                let mode = self.auth_mode();
                let viewer = readable_by(&ctx, &zones, read_set.as_deref(), mode, false);
                match self
                    .count_readable(&begun, &value, since, until, &viewer)
                    .await
                {
                    Ok((n, cut)) => Self::send(ws, &count_answer(sub_id, n, cut)),
                    Err(stop) => Self::send_closed(ws, sub_id, refusal(stop)),
                }
                return;
            }
            if let MessageCount::Groups(groups, exceptions) = cached {
                let mut count = 0u64;
                for (channel, n) in groups {
                    let zone = self.cached_channel_zone(&channel, &zones).await;
                    if matches!(
                        channel_read_decision_for(42, &zone, &zones, &ctx),
                        ReadDecision::Deliver
                    ) {
                        count += n;
                    }
                }
                for event in &exceptions {
                    if matches!(
                        self.authorize_event(event, &ctx, &zones, None).await,
                        ReadDecision::Deliver | ReadDecision::DeliverAs(_)
                    ) {
                        count += 1;
                    }
                }
                Self::send_count(ws, sub_id, count);
                return;
            }
            tab = Some(begun);
        }

        let read = self.events_for(&filters, &ctx, &zones, read_set.as_deref(), &reads);
        let read = read.await;
        if let Some(tab) = tab {
            tab.settle(0, reads.take().pop().flatten().or(Some(NEWEST_ROWS_MOST)));
        }
        let events = match read {
            Ok(events) => events,
            Err(e) => {
                console_error!("COUNT {sub_id}: stored read failed: {e}");
                Self::send_closed(ws, sub_id, COUNT_BUSY_REASON);
                return;
            }
        };

        let mut count: u64 = 0;
        let page = self.reference_page(&events, &zones).await;
        for event in &events {
            let readable = match &read_set {
                Some(set) => gift_wrap_readable_by_any(event, set),
                None => gift_wrap_readable_by(event, session_pubkey.as_deref()),
            };
            if !readable {
                continue;
            }
            match self.authorize_event(event, &ctx, &zones, Some(&page)).await {
                ReadDecision::Deliver | ReadDecision::DeliverAs(_) => count += 1,
                ReadDecision::Withhold => {}
            }
        }
        Self::send_count(ws, sub_id, count);
    }
}

/// A kind-5 `a` reference that names a real address the signer may delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ARefTarget<'a> {
    pub kind: u64,
    pub pubkey: &'a str,
    pub d_tag: &'a str,
    /// Always [`EventTreatment::Replaceable`] or
    /// [`EventTreatment::ParameterizedReplaceable`].
    pub treatment: EventTreatment,
}

/// Whether a kind-5 `a` reference should act, and on what.
///
/// An address only exists for (parameterised) replaceable kinds. For any other
/// kind the reference is ignored entirely, neither deleted nor tombstoned:
/// `kind = 1 AND pubkey = ? AND d_tag = ''` would otherwise match every kind-1
/// that author ever posted, so one `["a","1:<pubkey>:"]` was a mass delete.
/// The reference is read by [`nostr_bbs_core::coordinate::parse_coordinate`],
/// the parser the KF-44 governance gate also uses: it used to be read here as
/// a decimal number, so `31403.0` passed the gate (which read an integer) and
/// was deleted here as kind 31403. A reference that is not
/// canonical acts on nothing, and the handler refuses its kind-5 whole first.
/// Without delete-any privilege the address must be the signer's own.
pub(crate) fn a_ref_target<'a>(
    a_ref: &'a str,
    signer: &str,
    can_delete_any: bool,
) -> Option<ARefTarget<'a>> {
    let nostr_bbs_core::coordinate::Coordinate {
        kind,
        pubkey,
        d: d_tag,
    } = nostr_bbs_core::coordinate::parse_coordinate(a_ref).ok()?;
    if kind > u32::MAX as u64 {
        return None;
    }
    if !can_delete_any && pubkey != signer {
        return None;
    }
    let treatment = event_treatment(kind);
    matches!(
        treatment,
        EventTreatment::Replaceable | EventTreatment::ParameterizedReplaceable
    )
    .then_some(ARefTarget {
        kind,
        pubkey,
        d_tag,
        treatment,
    })
}

#[cfg(test)]
mod a_ref_target_tests {
    use super::*;

    const ME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const THEM: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_regular_kind_a_ref_never_acts() {
        for kind in [1, 5, 7, 42, 1059, 9024, 29_999, 40_000] {
            for privileged in [false, true] {
                assert_eq!(
                    a_ref_target(&format!("{kind}:{ME}:"), ME, privileged),
                    None,
                    "kind {kind}, delete-any {privileged}"
                );
            }
        }
        assert_eq!(a_ref_target(&format!("1:{THEM}:"), ME, true), None);
    }

    #[test]
    fn replaceable_and_addressable_kinds_act() {
        for (kind, treatment) in [
            (0, EventTreatment::Replaceable),
            (3, EventTreatment::Replaceable),
            (10_002, EventTreatment::Replaceable),
            (30_023, EventTreatment::ParameterizedReplaceable),
            (39_999, EventTreatment::ParameterizedReplaceable),
        ] {
            let a = format!("{kind}:{ME}:post:with:colons");
            assert_eq!(
                a_ref_target(&a, ME, false),
                Some(ARefTarget {
                    kind,
                    pubkey: ME,
                    d_tag: "post:with:colons",
                    treatment,
                })
            );
        }
    }

    #[test]
    fn ephemeral_kinds_never_act() {
        assert_eq!(a_ref_target(&format!("20000:{ME}:"), ME, true), None);
    }

    #[test]
    fn another_authors_address_needs_delete_any() {
        let a = format!("30023:{THEM}:post");
        assert_eq!(a_ref_target(&a, ME, false), None);
        assert_eq!(a_ref_target(&a, ME, true).map(|t| t.pubkey), Some(THEM));
    }

    #[test]
    fn a_malformed_kind_never_acts() {
        for a in [
            format!("-1:{ME}:"),
            format!("0.5:{ME}:"),
            format!("x:{ME}:"),
            format!("99999999999:{ME}:"),
            format!("30023:{ME}"),
        ] {
            assert_eq!(a_ref_target(&a, ME, true), None, "{a}");
        }
    }
}

// ---------------------------------------------------------------------------
// NIP-09: the member kind-5 gate — pure decisions
// ---------------------------------------------------------------------------
//
// Every forum client folds EVERY `e` tag of a stored or broadcast kind-5 into
// its tombstones (forum-client `stores/tombstones.rs` `fold_deletion`), and for
// an ordinary post it honours the tombstone with no author check: it trusts
// this gate to have decided who may delete what. Only a restored sealed
// original is also checked client-side (its author, or a relay-vouched admin).
// So for a member (no delete-any privilege) the gate must vouch for each `e`
// tag before the kind-5 is accepted. Ignoring a bad tag relay-side and
// accepting the rest is not an option: the event is signed, the relay cannot
// strip a tag, and clients would still hide the id. A kind-5 with any target
// the member cannot be shown to own is therefore refused whole.
//
// A member may name: their own stored event; a gift wrap addressed to one of
// their recipient keys; or an id whose deletion by them the relay already
// accepted (a `deleted_events` row for `(id, signer)`), so retries and
// re-broadcasts keep working. They may NOT name a sealed original (ADR-2017):
// its author is inside the envelope's ciphertext, the relay cannot check it,
// and clients would hide it on the member's say-so. Only a moderator removes
// migrated posts, and their deletion also removes the envelope.

/// Refusal for a member's kind-5 with a target they cannot be shown to own. It is
/// one text for another author's stored event, for a sealed original (ADR-2017) and
/// for an id this relay holds nothing for, because the signer may not be allowed to
/// know which of them it is. Deleting an id before it is stored is given up too: the
/// relay cannot tell the signer's future event from someone else's purged one.
pub(crate) const DELETE_NOT_OWN_REFUSAL: &str =
    "restricted: members delete only their own events that this relay holds; ask a moderator for others";

/// Refusal when the targets could not be checked. The gate fails closed: an
/// unchecked kind-5 would be broadcast and folded by every client.
pub(crate) const DELETE_LOOKUP_REFUSAL: &str = "error: could not check deletion targets, try again";

/// The distinct `e` targets of a kind-5, in tag order.
pub(crate) fn deletion_e_targets(event: &NostrEvent) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for t in &event.tags {
        if t.len() >= 2 && t[0] == "e" && !out.contains(&t[1].as_str()) {
            out.push(t[1].as_str());
        }
    }
    out
}

/// Whether `id` is in the form the relay stores ids: 64 lowercase hex.
///
/// Clients lowercase `e` values before folding, while D1 compares exactly, so
/// an uppercase rendering of someone else's id would find no row yet still
/// hide the event on every client. Anything non-canonical is unknown.
pub(crate) fn is_canonical_event_id(id: &str) -> bool {
    nostr_bbs_core::coordinate::is_lower_hex64(id)
}

/// One row of [`crate::DELETION_TARGETS_CLASSIFY_SQL`]: a target that is not
/// a stored event of the signer's.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub(crate) struct DeletionTargetRow {
    /// The `e` target as named.
    pub target: String,
    /// The stored row's author, `None` when there is no row.
    pub pubkey: Option<String>,
    /// The stored row's kind, `None` when there is no row.
    pub kind: Option<f64>,
    /// The stored row's tags JSON, returned for kind 1059 only.
    pub tags: Option<String>,
    /// Non-zero when there is no row and a stored kind-42's `sealed` tag
    /// names the target.
    pub sealed: f64,
    /// Non-zero when there is no row and `deleted_events` holds
    /// `(target, signer)`.
    pub tombstoned: f64,
}

/// How a member's target that is not their own stored event stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberTarget<'a> {
    /// Another author's stored event: refused, unless it is a gift wrap
    /// addressed to one of the signer's recipient keys.
    Foreign {
        /// The stored kind.
        kind: u64,
        /// The stored tags JSON (kind 1059 only).
        tags: Option<&'a str>,
    },
    /// No row, but the signer's deletion of it was accepted before: already
    /// deleted, so naming it again hides nothing new. Accepted.
    AlreadyDeleted,
    /// No row, but a sealed envelope wraps it (ADR-2017): refused for members.
    SealedOriginal,
    /// No row, no record, no envelope: refused.
    Unknown,
}

/// Classify one row. A stored row is judged by its author before either flag
/// is read, so neither can launder another author's stored event. With no
/// row, a sealed original refuses even when the signer holds a tombstone for
/// the id: claims written before this gate existed (any id a member once named,
/// and the backfill from stored kind-5s) must not reopen sealed originals.
pub(crate) fn classify_member_target(row: &DeletionTargetRow) -> MemberTarget<'_> {
    match (row.pubkey.as_deref(), row.kind) {
        (Some(_), Some(kind)) => MemberTarget::Foreign {
            kind: kind as u64,
            tags: row.tags.as_deref(),
        },
        // A row without a kind cannot exist (`kind` is NOT NULL); treat the
        // impossible shape as the refusal, never as an acceptance.
        (Some(_), None) => MemberTarget::Unknown,
        (None, _) if row.sealed != 0.0 => MemberTarget::SealedOriginal,
        (None, _) if row.tombstoned != 0.0 => MemberTarget::AlreadyDeleted,
        (None, _) => MemberTarget::Unknown,
    }
}

/// Whether deciding `targets` needs the signer's recipient-key set: some
/// foreign target is a gift wrap.
pub(crate) fn needs_recipient_set(targets: &[MemberTarget<'_>]) -> bool {
    targets
        .iter()
        .any(|t| matches!(t, MemberTarget::Foreign { kind, .. } if *kind == GIFT_WRAP_KIND))
}

/// The member gate's verdict over every target that is not the signer's own
/// stored event (own rows never reach here). `own_keys` is the signer's
/// recipient-key set, `None` when the feature is off or the lookup failed, in
/// which case no foreign wrap counts as theirs.
///
/// The answer is the same for every target that is not theirs, however many there
/// are and beside whatever else.
pub(crate) fn member_deletion_refusal(
    targets: &[MemberTarget<'_>],
    own_keys: Option<&[String]>,
) -> Option<&'static str> {
    let theirs = targets.iter().all(|t| match *t {
        MemberTarget::AlreadyDeleted => true,
        MemberTarget::Foreign { kind, tags } => matches!(
            (own_keys, tags),
            (Some(set), Some(tags)) if crate::recipient_keys::wrap_addressed_to(kind, tags, set)
        ),
        MemberTarget::SealedOriginal | MemberTarget::Unknown => false,
    });
    (!theirs).then_some(DELETE_NOT_OWN_REFUSAL)
}

/// The envelopes a moderator's deletion may remove: those written by an admin,
/// as the ADR-2017 ingest gate requires of every envelope. `admins` holds the
/// distinct envelope authors found to be admins. A kind-42 by anyone else that
/// merely looks like an envelope (stored before the gate existed) is left.
pub(crate) fn admin_envelopes<'a>(rows: &'a [(String, String)], admins: &[&str]) -> Vec<&'a str> {
    rows.iter()
        .filter(|(_, author)| admins.contains(&author.as_str()))
        .map(|(id, _)| id.as_str())
        .collect()
}

/// What a moderator's deletion goes on with: the encrypted copies found, or the
/// refusal the moderator reads when the lookup failed.
pub(crate) fn sealed_copies_or_refusal(
    looked_up: std::result::Result<Vec<SealedCopy>, String>,
) -> std::result::Result<Vec<SealedCopy>, &'static str> {
    looked_up.map_err(|_| DELETE_LOOKUP_REFUSAL)
}

/// The encrypted copies a moderator's deletion removes: those found before it
/// was stored, and any that a second look at the time of deletion adds (one
/// stored in between). A second look that fails takes none away.
pub(crate) fn with_later_copies(
    first: &[SealedCopy],
    later: std::result::Result<Vec<SealedCopy>, String>,
) -> Vec<SealedCopy> {
    let mut all = first.to_vec();
    for copy in later.unwrap_or_default() {
        if !all.contains(&copy) {
            all.push(copy);
        }
    }
    all
}

/// A row of [`crate::SEALED_ENVELOPES_FOR_SQL`]: an envelope and its author.
#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
pub(crate) struct SealedCopy {
    pub(crate) id: String,
    pub(crate) pubkey: String,
}

#[cfg(test)]
mod member_deletion_gate_tests {
    use super::*;

    const ME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const THEM: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const INBOX: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn kind5(tags: Vec<Vec<&str>>) -> NostrEvent {
        NostrEvent {
            id: "0".repeat(64),
            pubkey: ME.into(),
            created_at: 1_700_000_000,
            kind: 5,
            tags: tags
                .into_iter()
                .map(|t| t.into_iter().map(String::from).collect())
                .collect(),
            content: String::new(),
            sig: String::new(),
        }
    }

    fn row(
        pubkey: Option<&str>,
        kind: Option<f64>,
        tags: Option<&str>,
        sealed: bool,
    ) -> DeletionTargetRow {
        DeletionTargetRow {
            target: "1".repeat(64),
            pubkey: pubkey.map(String::from),
            kind,
            tags: tags.map(String::from),
            sealed: if sealed { 1.0 } else { 0.0 },
            tombstoned: 0.0,
        }
    }

    fn tombstoned(mut r: DeletionTargetRow) -> DeletionTargetRow {
        r.tombstoned = 1.0;
        r
    }

    #[test]
    fn e_targets_are_distinct_and_ignore_other_tags() {
        let a = "1".repeat(64);
        let b = "2".repeat(64);
        let ev = kind5(vec![
            vec!["e", &a],
            vec!["a", "30023:x:y"],
            vec!["e", &b],
            vec!["e", &a],
            vec!["e"],
            vec!["p", &b],
        ]);
        assert_eq!(deletion_e_targets(&ev), vec![a.as_str(), b.as_str()]);
        assert!(deletion_e_targets(&kind5(vec![vec!["a", "0:x:"]])).is_empty());
    }

    #[test]
    fn only_lowercase_64_hex_is_canonical() {
        assert!(is_canonical_event_id(&"0123456789abcdef".repeat(4)));
        for bad in [
            "0123456789ABCDEF".repeat(4),
            "a".repeat(63),
            "a".repeat(65),
            "g".repeat(64),
            String::new(),
            format!("{} ", "a".repeat(63)),
        ] {
            assert!(!is_canonical_event_id(&bad), "{bad:?}");
        }
    }

    #[test]
    fn a_stored_row_is_judged_by_its_author_before_the_sealed_flag() {
        // The SQL never sets `sealed` for a stored row; even if it did, a
        // foreign row stays foreign.
        assert_eq!(
            classify_member_target(&row(Some(THEM), Some(42.0), None, true)),
            MemberTarget::Foreign {
                kind: 42,
                tags: None
            }
        );
        assert_eq!(
            classify_member_target(&row(None, None, None, true)),
            MemberTarget::SealedOriginal
        );
        assert_eq!(
            classify_member_target(&row(None, None, None, false)),
            MemberTarget::Unknown
        );
        assert_eq!(
            classify_member_target(&row(Some(THEM), None, None, true)),
            MemberTarget::Unknown,
            "an impossible row shape refuses"
        );
    }

    #[test]
    fn own_targets_only_and_no_targets_pass() {
        // Own stored rows are not returned by the lookup at all.
        assert_eq!(member_deletion_refusal(&[], None), None);
    }

    #[test]
    fn a_signers_earlier_deletion_counts_as_their_own() {
        assert_eq!(
            classify_member_target(&tombstoned(row(None, None, None, false))),
            MemberTarget::AlreadyDeleted
        );
        assert_eq!(
            member_deletion_refusal(&[MemberTarget::AlreadyDeleted], None),
            None
        );
        // A tombstone never turns another author's stored row into the signer's.
        assert_eq!(
            classify_member_target(&tombstoned(row(Some(THEM), Some(1.0), None, false))),
            MemberTarget::Foreign {
                kind: 1,
                tags: None
            }
        );
    }

    #[test]
    fn a_tombstone_never_reopens_a_sealed_original() {
        // Claims written before this gate (any id once named, the kind-5
        // backfill) must not let a member delete a migrated post.
        assert_eq!(
            classify_member_target(&tombstoned(row(None, None, None, true))),
            MemberTarget::SealedOriginal
        );
    }

    #[test]
    fn an_unknown_target_refuses_the_whole_kind5() {
        let targets = [MemberTarget::AlreadyDeleted, MemberTarget::Unknown];
        assert_eq!(
            member_deletion_refusal(&targets, None),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
    }

    #[test]
    fn a_sealed_original_is_refused_for_a_member() {
        assert_eq!(
            member_deletion_refusal(&[MemberTarget::SealedOriginal], None),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
    }

    #[test]
    fn only_admin_authored_envelopes_are_removed() {
        let rows = vec![
            ("e1".to_string(), "admin".to_string()),
            ("e2".to_string(), "member".to_string()),
            ("e3".to_string(), "admin".to_string()),
        ];
        assert_eq!(admin_envelopes(&rows, &["admin"]), vec!["e1", "e3"]);
        assert!(admin_envelopes(&rows, &[]).is_empty());
    }

    /// Whatever a target is, alone or beside others, the answer does not say.
    #[test]
    fn the_refusal_does_not_say_what_a_target_is() {
        let foreign = |kind| MemberTarget::Foreign { kind, tags: None };
        let refused = [
            MemberTarget::Unknown,
            MemberTarget::SealedOriginal,
            foreign(1),
            foreign(42),
            foreign(1984),
            foreign(GIFT_WRAP_KIND),
        ];
        for one in refused {
            for other in refused.into_iter().chain([MemberTarget::AlreadyDeleted]) {
                for targets in [&[one][..], &[one, other], &[other, one]] {
                    let answer = member_deletion_refusal(targets, None);
                    assert_eq!(answer, Some(DELETE_NOT_OWN_REFUSAL), "{targets:?}");
                }
            }
        }
    }

    #[test]
    fn a_wrap_to_the_signers_recipient_key_is_theirs() {
        let to_me = serde_json::json!([["p", INBOX]]).to_string();
        let to_them = serde_json::json!([["p", THEM]]).to_string();
        let set = vec![INBOX.to_string()];
        let mine = [MemberTarget::Foreign {
            kind: GIFT_WRAP_KIND,
            tags: Some(&to_me),
        }];
        assert!(needs_recipient_set(&mine));
        assert_eq!(member_deletion_refusal(&mine, Some(&set)), None);
        assert_eq!(
            member_deletion_refusal(&mine, None),
            Some(DELETE_NOT_OWN_REFUSAL),
            "no recipient set (feature off or lookup failed) refuses"
        );
        let theirs = [MemberTarget::Foreign {
            kind: GIFT_WRAP_KIND,
            tags: Some(&to_them),
        }];
        assert_eq!(
            member_deletion_refusal(&theirs, Some(&set)),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
        // Only a wrap can be owned through a recipient key.
        let post = [MemberTarget::Foreign {
            kind: 42,
            tags: Some(&to_me),
        }];
        assert!(!needs_recipient_set(&post));
        assert_eq!(
            member_deletion_refusal(&post, Some(&set)),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
    }
}

// ---------------------------------------------------------------------------
// NIP-09: Deletion processing
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// The member kind-5 gate: `Some(reason)` when a signer without
    /// delete-any privilege may not have this kind-5 accepted. See the
    /// section comment above for why one bad target refuses the whole event.
    ///
    /// One D1 statement answers every `e` target (plus the signer's
    /// recipient-key set only when a foreign gift wrap is named). Any failure
    /// to look up refuses: this gate only ever runs for members, so failing
    /// closed can never block a moderator.
    pub(crate) async fn member_deletion_gate(&self, event: &NostrEvent) -> Option<&'static str> {
        let targets = deletion_e_targets(event);
        if targets.is_empty() {
            // Nothing a client folds: an `a`-only kind-5 is scoped to the
            // signer's own addresses by `a_ref_target`.
            return None;
        }
        if !targets.iter().all(|t| is_canonical_event_id(t)) {
            return Some(DELETE_NOT_OWN_REFUSAL);
        }
        let Ok(db) = self.env.d1("DB") else {
            return Some(DELETE_LOOKUP_REFUSAL);
        };
        let Ok(ids) = serde_json::to_string(&targets) else {
            return Some(DELETE_LOOKUP_REFUSAL);
        };
        let Ok(stmt) = db
            .prepare(crate::DELETION_TARGETS_CLASSIFY_SQL)
            .bind(&[JsValue::from_str(&ids), JsValue::from_str(&event.pubkey)])
        else {
            return Some(DELETE_LOOKUP_REFUSAL);
        };
        let rows = match stmt.all().await.map(|r| r.results::<DeletionTargetRow>()) {
            Ok(Ok(rows)) => rows,
            Ok(Err(e)) | Err(e) => {
                console_error!("kind-5 gate: target lookup failed: {e}");
                return Some(DELETE_LOOKUP_REFUSAL);
            }
        };
        let classes: Vec<MemberTarget<'_>> = rows.iter().map(classify_member_target).collect();
        let own_keys = if needs_recipient_set(&classes) && self.recipient_keys_enabled() {
            self.recipient_read_set(&Some(event.pubkey.clone())).await
        } else {
            None
        };
        member_deletion_refusal(&classes, own_keys.as_deref())
    }

    /// A moderator's kind-5 naming a sealed original (ADR-2017): delete the
    /// envelope rows that wrap it, each tombstoned first under its real
    /// author, so the deletion is real (not only a client-side fold) and the
    /// envelope cannot be published again. Ids are lowercased because clients
    /// fold the lowercase form, so the relay removes what they hide.
    ///
    /// Only rows with an envelope's full wire shape
    /// ([`crate::SEALED_ENVELOPES_FOR_SQL`]) written by an admin
    /// ([`admin_envelopes`]) are removed: a kind-42 that merely carries a
    /// `sealed` tag naming the id (possible before the ADR-2017 ingest gate)
    /// is not what the moderator named, so it stays. An envelope whose
    /// migrator has since lost admin standing therefore also stays, which is
    /// the pre-existing client-side-only outcome, not a wider deletion.
    ///
    /// `copies` come from [`Self::sealed_copies`]; a failed statement here
    /// leaves that envelope in place and never stops the rest of the
    /// moderator's deletion.
    async fn delete_sealed_envelopes(&self, db: &D1Database, copies: &[SealedCopy], now: u64) {
        let rows: Vec<(String, String)> = copies
            .iter()
            .map(|c| (c.id.clone(), c.pubkey.clone()))
            .collect();
        // One admin check per distinct author (normally the single migrator),
        // through the cache the ingest gate already uses.
        let mut admins: Vec<&str> = Vec::new();
        let mut checked: Vec<&str> = Vec::new();
        for (_, author) in &rows {
            if checked.contains(&author.as_str()) {
                continue;
            }
            checked.push(author);
            if self.admin_cache.is_admin(author, &self.env).await {
                admins.push(author);
            }
        }
        for envelope in admin_envelopes(&rows, &admins) {
            // Separate statements, never one batch: a failed tombstone must
            // not undo the deletion (see `tombstone_before_delete`).
            let _ = crate::tombstone_before_delete(
                db,
                crate::TombstoneTarget::RegularEvent(envelope),
                now,
            )
            .await;
            if let Ok(del) = db
                .prepare(crate::SEALED_ENVELOPE_DELETE_SQL)
                .bind(&[JsValue::from_str(envelope)])
            {
                if let Err(e) = del.run().await {
                    console_error!("kind-5: sealed envelope delete failed: {e}");
                }
            }
        }
    }

    /// The stored envelopes that wrap an original this kind-5 names, or why
    /// they could not be looked up.
    async fn sealed_copies(
        &self,
        event: &NostrEvent,
    ) -> std::result::Result<Vec<SealedCopy>, String> {
        let mut originals: Vec<String> = Vec::new();
        for tag in event.tags.iter().filter(|t| t.len() >= 2 && t[0] == "e") {
            let id = tag[1].to_ascii_lowercase();
            if is_canonical_event_id(&id) && !originals.contains(&id) {
                originals.push(id);
            }
        }
        if originals.is_empty() {
            return Ok(Vec::new());
        }
        let ids = serde_json::to_string(&originals).map_err(|e| e.to_string())?;
        self.env
            .d1("DB")
            .map_err(|e| e.to_string())?
            .prepare(crate::SEALED_ENVELOPES_FOR_SQL)
            .bind(&[JsValue::from_str(&ids)])
            .map_err(|e| e.to_string())?
            .all()
            .await
            .map_err(|e| e.to_string())?
            .results()
            .map_err(|e| e.to_string())
    }

    /// Whether `event` is covered by a NIP-09 tombstone. Regular events are
    /// matched on `(id, author)` only; (parameterised) replaceable events also
    /// against their address. A failed lookup answers `false`: the tombstone is
    /// a re-insert guard, not an availability gate.
    pub(crate) async fn is_deleted(&self, event: &NostrEvent) -> bool {
        let Ok(db) = self.env.d1("DB") else {
            return false;
        };
        #[derive(serde::Deserialize)]
        struct Row {
            deleted: f64,
        }
        let id = JsValue::from_str(&event.id);
        let author = JsValue::from_str(&event.pubkey);
        let bound = match event_treatment(event.kind) {
            EventTreatment::Replaceable | EventTreatment::ParameterizedReplaceable => {
                db.prepare(crate::IS_DELETED_ADDRESSABLE_SQL).bind(&[
                    id,
                    author,
                    JsValue::from_f64(event.kind as f64),
                    JsValue::from_str(crate::address_d_tag(
                        event.kind,
                        &filter::d_tag_value(event),
                    )),
                    JsValue::from_f64(event.created_at as f64),
                ])
            }
            _ => db.prepare(crate::IS_DELETED_ID_SQL).bind(&[id, author]),
        };
        let Ok(sel) = bound else {
            return false;
        };
        matches!(sel.first::<Row>(None).await, Ok(Some(r)) if r.deleted != 0.0)
    }

    /// Process a kind-5 deletion event: delete targeted events by the same
    /// author, or — when `can_delete_any` (admin / TL3+, mirroring the EVENT
    /// gate) — anyone's, including the sealed envelopes that wrap a named
    /// original. Without the flag the SQL keeps the author constraint, so a
    /// gate regression can never widen deletion via this path alone.
    pub(crate) async fn process_deletion(
        &self,
        deletion_event: &NostrEvent,
        can_delete_any: bool,
        sealed_copies: &[SealedCopy],
    ) {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return,
        };

        // Collect "e" tags (direct event ID targets)
        let target_ids: Vec<&str> = deletion_event
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "e")
            .map(|t| t[1].as_str())
            .collect();

        let now = auth::js_now_secs();
        let mut own_keys: Option<Vec<String>> = None;
        for target_id in &target_ids {
            // NIP-09 tombstone, so the target cannot be published again. The
            // signer's own claim always; for a moderator deleting someone
            // else's event, also under that event's real author (and its
            // address, if replaceable, as the report route records), read from
            // the row before it goes. A claim naming the wrong author blocks
            // nothing: the id commits to its author.
            // Every statement below carries the "has not
            // taken effect" predicate itself, so whatever came to take effect
            // since the gate ran is neither tombstoned nor deleted.
            let well_formed = is_canonical_event_id(target_id);
            if well_formed {
                if let Ok(ins) = db
                    .prepare(super::governance_deletion::KIND5_TOMBSTONE_ID_SQL)
                    .bind(&[
                        JsValue::from_str(target_id),
                        JsValue::from_str(&deletion_event.pubkey),
                        JsValue::from_f64(now as f64),
                    ])
                {
                    let _ = ins.run().await;
                }
            }
            // The address too, if the row is replaceable, so an older signed
            // version cannot be stored again: any author's for a moderator, the
            // signer's own only otherwise (their DELETE is scoped the same way).
            if well_formed {
                if can_delete_any {
                    let bound = db
                        .prepare(super::governance_deletion::KIND5_TOMBSTONE_EVENT_ADDRESS_SQL)
                        .bind(&[JsValue::from_str(target_id), JsValue::from_f64(now as f64)]);
                    if let Ok(stmt) = bound {
                        if let Err(e) = stmt.run().await {
                            worker::console_error!("tombstone for {target_id} failed: {e}");
                        }
                    }
                } else {
                    let target = crate::TombstoneTarget::OwnEventAddress {
                        id: target_id,
                        author: &deletion_event.pubkey,
                    };
                    let _ = crate::tombstone_before_delete(&db, target, now).await;
                }
            }
            let result = if can_delete_any {
                let stmt = db.prepare(super::governance_deletion::KIND5_DELETE_ANY_SQL);
                match stmt.bind(&[JsValue::from_str(target_id)]) {
                    Ok(s) => s.run().await,
                    Err(_) => continue,
                }
            } else {
                let stmt = db.prepare(super::governance_deletion::KIND5_DELETE_OWN_SQL);
                match stmt.bind(&[
                    JsValue::from_str(target_id),
                    JsValue::from_str(&deletion_event.pubkey),
                ]) {
                    Ok(s) => s.run().await,
                    Err(_) => continue,
                }
            };
            let _ = result;

            // Phase 2 recipient branch, kind 1059 only: the wrap's first `p`
            // must be one of the signer's own recipient keys (decided in Rust
            // on the first `p`, never by an any-`p` SQL match).
            if !can_delete_any && self.recipient_keys_enabled() {
                if own_keys.is_none() {
                    own_keys = self
                        .recipient_read_set(&Some(deletion_event.pubkey.clone()))
                        .await;
                }
                let Some(set) = own_keys.as_ref() else {
                    continue;
                };
                #[derive(serde::Deserialize)]
                struct WrapRow {
                    kind: f64,
                    tags: String,
                    pubkey: String,
                }
                let Ok(sel) = db
                    .prepare("SELECT kind, tags, pubkey FROM events WHERE id = ?1 AND kind = 1059 LIMIT 1")
                    .bind(&[JsValue::from_str(target_id)])
                else {
                    continue;
                };
                if let Ok(Some(row)) = sel.first::<WrapRow>(None).await {
                    if crate::recipient_keys::wrap_addressed_to(row.kind as u64, &row.tags, set) {
                        // Tombstone under the wrap's own (ephemeral) author:
                        // the recipient's claim alone would block nothing.
                        if let Ok(ins) = db.prepare(crate::DELETED_EVENT_INSERT_SQL).bind(&[
                            JsValue::from_str(target_id),
                            JsValue::from_str(&row.pubkey),
                            JsValue::from_f64(now as f64),
                        ]) {
                            let _ = ins.run().await;
                        }
                        if let Ok(del) = db
                            .prepare("DELETE FROM events WHERE id = ?1 AND kind = 1059")
                            .bind(&[JsValue::from_str(target_id)])
                        {
                            let _ = del.run().await;
                        }
                    }
                }
            }
        }

        // ADR-2017: an original whose plaintext row was purged lives on only
        // inside its envelope. A moderator's deletion removes that too. A
        // member's kind-5 never names a sealed original (the gate refuses it,
        // as the relay cannot read the original's author), and this branch is
        // moderator-only besides.
        if can_delete_any {
            let later = self.sealed_copies(deletion_event).await.inspect_err(|e| {
                console_error!("kind-5: second encrypted copy lookup failed: {e}");
            });
            self.delete_sealed_envelopes(&db, &with_later_copies(sealed_copies, later), now)
                .await;
        }

        // Collect "a" tags (parameterized replaceable targets: "kind:pubkey:d-tag")
        let a_targets: Vec<&str> = deletion_event
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "a")
            .map(|t| t[1].as_str())
            .collect();

        for a_ref in &a_targets {
            // A regular kind names no address and is ignored: see `a_ref_target`.
            let Some(ARefTarget {
                kind,
                pubkey,
                d_tag,
                treatment,
            }) = a_ref_target(a_ref, &deletion_event.pubkey, can_delete_any)
            else {
                continue;
            };
            // NIP-09: versions up to the deletion stay deleted, but never past
            // now (a kind-5 may be dated ahead within the drift allowance).
            let until = deletion_event.created_at.min(now);
            if let Ok(ins) = db
                .prepare(super::governance_deletion::KIND5_TOMBSTONE_ADDRESS_SQL)
                .bind(&[
                    JsValue::from_f64(kind as f64),
                    JsValue::from_str(pubkey),
                    JsValue::from_str(crate::address_d_tag(kind, d_tag)),
                    JsValue::from_f64(until as f64),
                ])
            {
                let _ = ins.run().await;
            }

            // NIP-09: a version newer than the deletion stays. Bounded by the
            // deletion's own created_at (not clamped to now), so a version
            // pre-dated within the drift allowance cannot outlive it. A plain
            // replaceable is one slot per (kind, author): a stored version
            // carrying a stray `d` tag is the same address, so match it too.
            let (kind_js, author_js) = (JsValue::from_f64(kind as f64), JsValue::from_str(pubkey));
            let until_js = JsValue::from_f64(deletion_event.created_at as f64);
            let bound = if treatment == EventTreatment::Replaceable {
                db.prepare(super::governance_deletion::KIND5_DELETE_REPLACEABLE_SQL)
                    .bind(&[kind_js, author_js, until_js])
            } else {
                db.prepare(super::governance_deletion::KIND5_DELETE_ADDRESS_SQL)
                    .bind(&[kind_js, author_js, JsValue::from_str(d_tag), until_js])
            };
            let _ = match bound {
                Ok(s) => s.run().await,
                Err(_) => continue,
            };
        }
    }
}

// ---------------------------------------------------------------------------
// Trust / zone helper methods
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Check whether a pubkey is the creator of a channel.
    ///
    /// Reads the `channel_creators` row persisted when the kind-40 event was
    /// saved, so deleting that event (kind-5) does not change the answer. A
    /// channel created before the table existed has no row; it falls back to the
    /// kind-40 event, which is the best evidence left.
    pub(crate) async fn is_channel_creator(&self, subjects: &[&str], channel_id: &str) -> bool {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return false,
        };

        #[derive(serde::Deserialize)]
        struct ChannelCreatorRow {
            pubkey: String,
        }

        for sql in [
            "SELECT pubkey FROM channel_creators WHERE channel_id = ?1 LIMIT 1",
            "SELECT pubkey FROM events WHERE id = ?1 AND kind = 40 LIMIT 1",
        ] {
            let Ok(bound) = db.prepare(sql).bind(&[JsValue::from_str(channel_id)]) else {
                continue;
            };
            if let Ok(Some(row)) = bound.first::<ChannelCreatorRow>(None).await {
                return creator_matches(&row.pubkey, subjects);
            }
        }
        false
    }

    /// ADR-099: whether device-key honouring is enabled. Reads the
    /// `DEVICE_KEYS_ENABLED` Worker var; only the exact string `"true"` enables
    /// the feature. Absent/empty/any-other value ⇒ disabled (default off).
    ///
    /// ADR-2004 keeps this check **independent** of the auth worker's — the
    /// relay reads its own binding and decides alone, never calling across.
    /// Only the parse *rule* is shared ([`nostr_bbs_core::feature_gate`]) so the
    /// two gates cannot drift on what `"true"` means, which is precisely the
    /// "kept in lockstep" obligation the ADR records as the cost of duplication.
    pub(crate) fn device_keys_enabled(&self) -> bool {
        device_keys_enabled_var(
            switches::worker_var(self.env.as_ref(), DEVICE_KEYS_ENABLED_VAR).as_deref(),
        )
    }

    /// ADR-099: resolve the EFFECTIVE principal for `pubkey`, applied to read
    /// scope (cohorts/zone access) and the write-gate allowlist check.
    ///
    /// Gated by `DEVICE_KEYS_ENABLED`. When off, this is a pure identity
    /// passthrough (no D1 read at all) — guaranteeing zero behaviour change. When
    /// on, a registered non-revoked device key resolves to its OWNER; otherwise
    /// the input pubkey is returned unchanged. What writes is refused when the
    /// lookup fails.
    pub(crate) async fn effective_pubkey(
        &self,
        pubkey: &str,
    ) -> std::result::Result<String, trust::LookupFailed> {
        if !self.device_keys_enabled() {
            return Ok(pubkey.to_string());
        }
        let link = self.cached_device_link(pubkey).await?;
        let link = link.filter(|link| !link.is_revoked());
        let owner = link.as_ref().map(|link| link.owner_pubkey.as_str());
        Ok(effective_principal(pubkey, owner, true))
    }

    /// The member who answers for `pubkey`: the owner of a device key, revoked
    /// since or not and whether or not device keys are honoured, else itself.
    pub(crate) async fn answering_member(
        &self,
        pubkey: &str,
    ) -> std::result::Result<String, trust::LookupFailed> {
        let link = self.cached_device_link(pubkey).await?;
        Ok(link.map_or_else(|| pubkey.to_string(), |link| link.owner_pubkey))
    }

    /// [`effective_pubkey`](Self::effective_pubkey) for what is read. When the
    /// lookup fails the key reads as itself, which for a device key is less than
    /// its owner.
    async fn reading_principal(&self, pubkey: &str) -> String {
        let principal = self.effective_pubkey(pubkey).await;
        principal.unwrap_or_else(|_| pubkey.to_string())
    }

    pub(crate) async fn is_registered_agent(&self, pubkey: &str) -> bool {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return false,
        };

        #[derive(serde::Deserialize)]
        struct AgentActiveRow {
            active: u32,
        }

        let stmt = db.prepare("SELECT active FROM agent_registry WHERE pubkey = ?1 LIMIT 1");
        match stmt.bind(&[JsValue::from_str(pubkey)]) {
            Ok(s) => match s.first::<AgentActiveRow>(None).await {
                Ok(Some(row)) => row.active == 1,
                _ => false,
            },
            Err(_) => false,
        }
    }

    /// The relay's advertised `ESCALATION_DEFAULT_TIER` (NIP-11), as a tier.
    ///
    /// ADR-2011 §3 makes the advertisement load-bearing rather than decorative:
    /// an unlabelled 31402 folds to exactly this. Reading it here, from the same
    /// var `nip11.rs` advertises, is what stops the claim and the behaviour
    /// drifting apart.
    pub(crate) fn advertised_default_tier(&self) -> RiskTier {
        self.env
            .var("ESCALATION_DEFAULT_TIER")
            .map(|v| RiskTier::parse(&v.to_string()))
            .unwrap_or_default()
    }

    /// The relay's calibration selection key (FR6.3).
    ///
    /// Secret, and never advertised in NIP-11: its secrecy is the only thing
    /// stopping a requesting agent from grinding `d` tags until it finds one
    /// that sampling never selects.
    pub(crate) fn calibration_selection_key(&self) -> Vec<u8> {
        self.env
            .var(governance::ENV_CALIBRATION_SELECTION_KEY)
            .map(|v| v.to_string().into_bytes())
            .unwrap_or_default()
    }

    /// The tags of the 31400 panel a 31402 belongs to, where one can be resolved.
    ///
    /// Resolution order: the NIP-33 `a` tag (`31400:<pubkey>:<d>`), then a plain
    /// `panel` tag naming the panel's `d`, then the most recent panel the same
    /// agent published. A request whose panel cannot be resolved is not refused —
    /// it simply has no operator declaration to be tightened by.
    pub(crate) async fn resolve_panel_tags(&self, event: &NostrEvent) -> Option<Vec<Vec<String>>> {
        let db = self.env.d1("DB").ok()?;

        #[derive(serde::Deserialize)]
        struct TagsRow {
            tags: String,
        }

        // `a` is `<kind>:<pubkey>:<d>`, read by the one coordinate parser
        //; we only honour a 31400 address in canonical form.
        let addressed = governance::extract_tag(&event.tags, "a").and_then(|a| {
            let c = nostr_bbs_core::coordinate::parse_coordinate(a).ok()?;
            (c.kind == governance::KIND_PANEL_DEFINITION)
                .then(|| (c.pubkey.to_string(), c.d.to_string()))
        });
        let named = governance::extract_tag(&event.tags, "panel")
            .map(|d| (event.pubkey.clone(), d.to_string()));

        let row = if let Some((pubkey, d)) = addressed.or(named) {
            db.prepare(
                "SELECT tags FROM events WHERE kind = ?1 AND pubkey = ?2 AND d_tag = ?3 \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(&[
                JsValue::from_f64(governance::KIND_PANEL_DEFINITION as f64),
                JsValue::from_str(&pubkey),
                JsValue::from_str(&d),
            ])
            .ok()?
            .first::<TagsRow>(None)
            .await
            .ok()
            .flatten()
        } else {
            db.prepare(
                "SELECT tags FROM events WHERE kind = ?1 AND pubkey = ?2 \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(&[
                JsValue::from_f64(governance::KIND_PANEL_DEFINITION as f64),
                JsValue::from_str(&event.pubkey),
            ])
            .ok()?
            .first::<TagsRow>(None)
            .await
            .ok()
            .flatten()
        }?;

        serde_json::from_str::<Vec<Vec<String>>>(&row.tags).ok()
    }

    /// Project a 31402 ActionRequest into `broker_cases`, stamping the ADR-2011
    /// effective tier, the triple it derives from, the calibration mark and the
    /// panel's ageing deadline.
    ///
    /// The tier is computed here, once, at projection time — not read from the
    /// request by each consumer. That is what makes the boundary the operator's
    /// rather than the requesting agent's: every downstream surface reads
    /// `broker_cases.effective_tier` and there is nowhere else to look.
    ///
    /// Answers whether the case upsert ran without error (whether it took the
    /// case is read back by the caller).
    pub(crate) async fn project_action_request(&self, event: &NostrEvent) -> bool {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => return false,
        };

        let d_tag = governance::request_case_id(event);
        let category =
            governance::extract_tag(&event.tags, "category").unwrap_or("manual_submission");
        let subject_kind = governance::extract_tag(&event.tags, "subject-kind").unwrap_or("opaque");
        let subject_id = governance::extract_tag(&event.tags, "subject-id").unwrap_or("");
        let title = governance::extract_tag(&event.tags, "title").unwrap_or("Untitled");
        // The tag is a label (`high`, ...); `priority_rank` maps it to the
        // numeric column and still accepts a legacy integer.
        let priority: u32 =
            governance::priority_rank(governance::extract_tag(&event.tags, "priority"));

        let panel_tags = self.resolve_panel_tags(event).await;
        let calibration_key = self.calibration_selection_key();
        if calibration_key.is_empty() {
            // Reported, not silently tolerated: without a key the selection is
            // an unkeyed hash of an agent-chosen `d` tag, which the agent can
            // grind to escape sampling. Sampling still runs, because silently
            // disabling oversight is the worse of the two failures.
            console_warn!(
                "{} is unset: calibration sampling is predictable by the requesting agent",
                governance::ENV_CALIBRATION_SELECTION_KEY
            );
        }
        let advertised = self.advertised_default_tier();
        let legacy = plan_request_boundary(
            d_tag,
            &event.pubkey,
            &event.tags,
            &event.content,
            panel_tags.as_deref(),
            advertised,
            &calibration_key,
        );
        // ADR-2024: the operator-bound answer, from the panel bound to the
        // requester rather than the one the request cites. `warn` (default)
        // stores the legacy answer and logs the difference.
        let mode = self.panel_binding_mode();
        let bound_tags = self.bound_panel_tags(event).await;
        let bound = panel_binding::plan_bound_request_boundary(
            d_tag,
            &event.pubkey,
            &event.tags,
            &event.content,
            bound_tags.as_deref(),
            advertised,
            &calibration_key,
        );
        let choice = panel_binding::choose_boundary(mode, legacy, bound);
        if let Some(div) = choice.divergence {
            console_warn!(
                "ADR-2024 {}: case {} by {} legacy tier {} bound tier {} (stored {})",
                mode.as_str(),
                d_tag,
                event.pubkey,
                div.legacy.as_str(),
                div.bound.as_str(),
                choice.stored.effective.as_str()
            );
        }
        let boundary = choice.stored;

        let stmt = db.prepare(CASE_UPSERT_SQL);
        if let Ok(bound) = stmt.bind(&[
            JsValue::from_str(d_tag),
            JsValue::from_str(category),
            JsValue::from_str(subject_kind),
            JsValue::from_str(subject_id),
            JsValue::from_str(title),
            JsValue::from_str(&event.content),
            JsValue::from_f64(priority as f64),
            JsValue::from_str(&event.pubkey),
            JsValue::from_str(&event.id),
            JsValue::from_f64(event.created_at as f64),
            match boundary.declared {
                Some(t) => JsValue::from_str(t.as_str()),
                None => JsValue::NULL,
            },
            JsValue::from_str(boundary.effective.as_str()),
            match &boundary.props {
                Some(p) => JsValue::from_str(p.verifiability.as_str()),
                None => JsValue::NULL,
            },
            match &boundary.props {
                Some(p) => JsValue::from_str(p.reversibility.as_str()),
                None => JsValue::NULL,
            },
            match &boundary.props {
                Some(p) => JsValue::from_str(p.stakes.as_str()),
                None => JsValue::NULL,
            },
            JsValue::from_f64(u8::from(boundary.calibration_sample) as f64),
            match &boundary.probe_digest {
                Some(d) => JsValue::from_str(d),
                None => JsValue::NULL,
            },
            JsValue::from_f64(boundary.max_pending_hours as f64),
            match boundary.stale_after {
                Some(t) => JsValue::from_f64(t as f64),
                None => JsValue::NULL,
            },
        ]) {
            match bound.run().await {
                Ok(_) => true,
                Err(e) => {
                    console_error!("case upsert for request {} failed: {e}", event.id);
                    false
                }
            }
        } else {
            false
        }
    }

    /// The effective tier stored on a case, or `None` for a case projected
    /// before migration 0006 (which is not retro-gated on a tier nobody
    /// computed) or a case id the relay has never seen.
    pub(crate) async fn case_effective_tier(&self, case_id: &str) -> Option<RiskTier> {
        let db = self.env.d1("DB").ok()?;
        #[derive(serde::Deserialize)]
        struct TierRow {
            effective_tier: Option<String>,
        }
        db.prepare("SELECT effective_tier FROM broker_cases WHERE id = ?1 LIMIT 1")
            .bind(&[JsValue::from_str(case_id)])
            .ok()?
            .first::<TierRow>(None)
            .await
            .ok()
            .flatten()
            .and_then(|r| r.effective_tier)
            .map(|t| RiskTier::parse(&t))
    }

    /// Whether `pubkey` holds the `reviewer` governance role (FR6.2).
    pub(crate) async fn is_reviewer(&self, pubkey: &str) -> bool {
        let Ok(db) = self.env.d1("DB") else {
            return false;
        };
        let Ok(stmt) = db
            .prepare("SELECT role FROM broker_roles WHERE lower(pubkey) = ?1 AND role = ?2 LIMIT 1")
            .bind(&[
                JsValue::from_str(&pubkey.to_ascii_lowercase()),
                JsValue::from_str(governance::ROLE_REVIEWER),
            ])
        else {
            return false;
        };
        stmt.first::<serde_json::Value>(None)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    /// Whether an admin has delegated `case_id` to `pubkey` (FR6.2).
    ///
    /// The delegation is scoped to exactly one case: this returns false for
    /// every other case the same reviewer might try to decide.
    pub(crate) async fn is_delegated_for_case(&self, case_id: &str, pubkey: &str) -> bool {
        let Ok(db) = self.env.d1("DB") else {
            return false;
        };
        let Ok(stmt) = db
            .prepare(
                "SELECT case_id FROM case_delegations \
                 WHERE case_id = ?1 AND lower(delegate_pubkey) = ?2 LIMIT 1",
            )
            .bind(&[
                JsValue::from_str(case_id),
                JsValue::from_str(&pubkey.to_ascii_lowercase()),
            ])
        else {
            return false;
        };
        stmt.first::<serde_json::Value>(None)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    /// Record an admin's `Delegate{to}` so the 31403 gate will admit the
    /// delegatee for this one case (FR6.2, DDD §6 invariant 6).
    ///
    /// The delegating admin is kept on the row, so the delegation stays
    /// attributable to them even though the decision will be the delegatee's.
    pub(crate) async fn record_case_delegation(
        &self,
        case_id: &str,
        delegate_pubkey: &str,
        delegated_by: &str,
        decision_id: &str,
        at: u64,
    ) {
        let Ok(db) = self.env.d1("DB") else {
            return;
        };
        if let Ok(stmt) = db
            .prepare(
                "INSERT OR IGNORE INTO case_delegations \
                 (case_id, delegate_pubkey, delegated_by, decision_id, delegated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(&[
                JsValue::from_str(case_id),
                // Normalised on write as well as on read: the gate compares a
                // lowercased form, so a delegation stored in another casing
                // would silently never admit its delegatee.
                JsValue::from_str(&delegate_pubkey.to_ascii_lowercase()),
                JsValue::from_str(delegated_by),
                JsValue::from_str(decision_id),
                JsValue::from_f64(at as f64),
            ])
        {
            let _ = stmt.run().await;
        }
    }

    /// F6 (DDD §7a.1): the governance-role rank of a pubkey for the
    /// supersession-authority gradient.
    ///
    /// Combines the relay's own admin status (a whitelist admin ranks at least
    /// `admin`) with any explicit `broker_roles` grant (e.g. `owner`), taking the
    /// maximum. The absolute number is meaningless; only the ordering matters
    /// (`governance::broker::governance_role_rank`).
    pub(crate) async fn governance_rank(&self, pubkey: &str) -> u8 {
        use governance::broker::governance_role_rank;
        let mut rank = 0u8;
        if self.admin_cache.is_admin(pubkey, &self.env).await {
            rank = rank.max(governance_role_rank("admin"));
        }
        if let Ok(db) = self.env.d1("DB") {
            #[derive(serde::Deserialize)]
            struct RoleRow {
                role: String,
            }
            if let Ok(stmt) = db
                .prepare("SELECT role FROM broker_roles WHERE pubkey = ?1")
                .bind(&[JsValue::from_str(pubkey)])
            {
                if let Ok(result) = stmt.all().await {
                    if let Ok(rows) = result.results::<RoleRow>() {
                        for row in rows {
                            rank = rank.max(governance_role_rank(&row.role));
                        }
                    }
                }
            }
        }
        rank
    }

    /// The decision row `decision_id` names (a supersession's target), as the
    /// ingest gate and the projection read it. `Err` when the database did not
    /// answer, so a failed read is never taken for "no such decision".
    pub(crate) async fn load_superseded_decision(
        db: &worker::D1Database,
        decision_id: &str,
        named: Option<&str>,
    ) -> std::result::Result<Option<SupersededDecisionRow>, ()> {
        db.prepare(super::supersession_gate::SUPERSEDED_DECISION_SQL)
            .bind(&[
                JsValue::from_str(decision_id),
                named.map_or(JsValue::NULL, JsValue::from_str),
            ])
            .map_err(|_| ())?
            .first::<SupersededDecisionRow>(None)
            .await
            .map_err(|_| ())
    }

    /// The case row a governance projection hydrates its aggregate from.
    pub(crate) async fn load_broker_case(
        db: &worker::D1Database,
        case_id: &str,
    ) -> std::result::Result<Option<BrokerCaseRow>, ()> {
        db.prepare(BROKER_CASE_ROW_SQL)
            .bind(&[JsValue::from_str(case_id)])
            .map_err(|_| ())?
            .first::<BrokerCaseRow>(None)
            .await
            .map_err(|_| ())
    }

    /// Replay check shared by the governance projections: a receipt already at
    /// `projection-committed` is a duplicate, counted and never re-run.
    async fn committed_replay(
        env: &Env,
        db: &worker::D1Database,
        correlation: &receipts::ReceiptCorrelation,
    ) -> Option<ReceiptOutcome> {
        #[derive(serde::Deserialize)]
        struct PriorReceipt {
            stage: String,
        }
        let prior = match db
            .prepare("SELECT stage FROM governance_receipts WHERE event_id = ?1")
            .bind(&[JsValue::from_str(&correlation.event_id)])
        {
            Ok(stmt) => stmt.first::<PriorReceipt>(None).await,
            Err(error) => {
                return Some(ReceiptOutcome::NotRecorded {
                    error: format!("receipt lookup bind: {error:?}"),
                })
            }
        };
        match prior {
            Ok(Some(row)) if row.stage == "projection-committed" => {
                let store = receipts::D1ReceiptStore::new(match env.d1("DB") {
                    Ok(d) => d,
                    Err(e) => {
                        return Some(ReceiptOutcome::NotRecorded {
                            error: format!("DB binding: {e}"),
                        })
                    }
                });
                Some(
                    match store
                        .record_accepted(correlation, auth::js_now_secs())
                        .await
                    {
                        Ok(receipts::AcceptOutcome::Replay { replays, .. }) => {
                            ReceiptOutcome::DuplicateIgnored { replays }
                        }
                        Ok(_) => ReceiptOutcome::NotRecorded {
                            error: "committed receipt vanished".into(),
                        },
                        Err(error) => ReceiptOutcome::NotRecorded { error },
                    },
                )
            }
            Err(error) => Some(ReceiptOutcome::NotRecorded {
                error: format!("receipt lookup: {error:?}"),
            }),
            _ => None,
        }
    }

    /// Record the acceptance and park the receipt at `projection-failed` with a
    /// wire `token`: the event is durably held, the mutation did not happen.
    async fn refuse_projection(
        env: &Env,
        correlation: &receipts::ReceiptCorrelation,
        token: String,
    ) -> ReceiptOutcome {
        let Ok(store_db) = env.d1("DB") else {
            return ReceiptOutcome::NotRecorded {
                error: "DB binding missing".into(),
            };
        };
        let store = receipts::D1ReceiptStore::new(store_db);
        let now = auth::js_now_secs();
        let _ = store.record_accepted(correlation, now).await;
        let _ = store
            .mark_projection_failed(&correlation.event_id, &token, now)
            .await;
        ReceiptOutcome::ProjectionFailed { error: token }
    }

    /// Log a governance receipt outcome that did not apply, in the same words
    /// for every projection.
    fn log_receipt_outcome(event_id: &str, outcome: &ReceiptOutcome) {
        match outcome {
            ReceiptOutcome::ProjectionFailed { error } => {
                console_warn!(
                    "governance receipt {}: projection failed: {}",
                    event_id,
                    error
                );
            }
            ReceiptOutcome::NotRecorded { error } => {
                console_warn!(
                    "governance receipt {}: could not be recorded: {}",
                    event_id,
                    error
                );
            }
            _ => {}
        }
    }

    /// Project a *superseding* kind-31403 onto `broker_decisions` and the case
    /// (F6, `DDD-judgment-broker-context.md` §7a), through the ADR-2010 stage
    /// machine.
    ///
    /// Every check of [`plan_supersession`] already ran before storage, and the
    /// target's successor slot is already this event's (`supersession_gate`);
    /// the plan is re-derived here against the rows as they are now. A refused
    /// plan leaves the receipt at `projection-failed` with a token and writes
    /// nothing: the prior decision stands, unmutated, and the handler withdraws
    /// the event and gives the slot back. A good plan commits
    /// the superseding decision row, the `superseded_by` mark, the case's move to
    /// `superseded` and the receipt together, in one batch whose every statement
    /// must change exactly one row (the Nostr event itself is never touched,
    /// Invariant 5).
    pub(crate) async fn project_supersession(&self, event: &NostrEvent) -> ReceiptOutcome {
        let db = match self.env.d1("DB") {
            Ok(db) => db,
            Err(_) => {
                return ReceiptOutcome::NotRecorded {
                    error: "DB binding missing".to_string(),
                }
            }
        };
        let Some(correlation) = receipts::correlate(event) else {
            return ReceiptOutcome::Uncorrelated;
        };
        let Some(superseded_event_id) = governance::extract_supersedes_target(&event.tags) else {
            return ReceiptOutcome::Uncorrelated;
        };
        if let Some(done) = Self::committed_replay(&self.env, &db, &correlation).await {
            return done;
        }
        let case_id = correlation.case_id.clone();

        let target = match Self::load_superseded_decision(
            &db,
            &decision_id_for_event(superseded_event_id),
            Some(superseded_event_id),
        )
        .await
        {
            Ok(Some(target)) => target,
            Ok(None) => {
                return Self::refuse_projection(
                    &self.env,
                    &correlation,
                    SupersessionError::MissingSupersededDecision.token(),
                )
                .await
            }
            Err(()) => {
                return ReceiptOutcome::NotRecorded {
                    error: "superseded decision lookup failed".into(),
                }
            }
        };
        let case_row = match Self::load_broker_case(&db, &case_id).await {
            Ok(row) => row,
            Err(()) => {
                return ReceiptOutcome::NotRecorded {
                    error: "case lookup failed".into(),
                }
            }
        };

        let original_rank = self.governance_rank(&target.broker_pubkey).await;
        let superseder_rank = self.governance_rank(&event.pubkey).await;
        let ctx = SupersessionContext {
            case_id: &case_id,
            superseded_case_id: &target.case_id,
            superseded_by: target.superseded_by.as_deref(),
            case_row: case_row.as_ref(),
        };
        let proj = match plan_supersession(
            &event.id,
            Some(superseded_event_id),
            &event.content,
            &event.pubkey,
            &target.broker_pubkey,
            original_rank,
            superseder_rank,
            &ctx,
            event.created_at,
        ) {
            Ok(proj) => proj,
            Err(e) => return Self::refuse_projection(&self.env, &correlation, e.token()).await,
        };

        let commit = receipts::SupersessionCommit {
            event_id: event.id.clone(),
            case_id,
            superseded_event_id: superseded_event_id.to_string(),
            superseded_decision_id: proj.superseded_decision_id,
            expected_state: case_row.map(|r| r.state).unwrap_or_default(),
            decision_id: proj.decision_id,
            outcome: proj.outcome,
            outcome_detail: proj.outcome_detail,
            reasoning: proj.reasoning,
            broker_pubkey: event.pubkey.clone(),
            decided_at: event.created_at,
            signed_event: receipts::signed_event_json(event),
        };
        let store = receipts::D1ReceiptStore::new(db);
        let outcome = receipts::apply_with_receipt(
            &store,
            &correlation,
            receipts::Commit::Supersession(&commit),
            auth::js_now_secs(),
        )
        .await;
        Self::log_receipt_outcome(&event.id, &outcome);
        outcome
    }
}

// ---------------------------------------------------------------------------
// F11 (PRD-010): Federated kind allowlist helpers
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Check whether the event's pubkey belongs to a known mesh peer.
    ///
    /// Returns `true` when:
    ///   1. `MESH_MODE` is set to a value other than `"standalone"` (or empty), AND
    ///   2. `MESH_ALLOWED_REMOTE_DIDS` contains the pubkey.
    ///
    /// When `MESH_MODE` is `"standalone"` (the default) or the env var is absent,
    /// this always returns `false` — all events are treated as local.
    pub(crate) fn is_mesh_peer(&self, pubkey: &str) -> bool {
        let mesh_mode = match self.env.var("MESH_MODE") {
            Ok(val) => val.to_string(),
            Err(_) => return false,
        };

        if mesh_mode.is_empty() || mesh_mode == "standalone" {
            return false;
        }

        let allowed_dids = match self.env.var("MESH_ALLOWED_REMOTE_DIDS") {
            Ok(val) => val.to_string(),
            Err(_) => return false,
        };

        if allowed_dids.is_empty() {
            return false;
        }

        allowed_dids.split(',').any(|did| did.trim() == pubkey)
    }

    /// Check whether a given event kind is in the `MESH_FEDERATED_KINDS`
    /// allowlist.
    ///
    /// Reads `MESH_FEDERATED_KINDS` from the Worker env (comma-separated list
    /// of u64 values). When the env var is absent or empty, returns `false`
    /// (fail-closed: no kinds allowed from peers by default).
    pub(crate) fn is_federated_kind_allowed(&self, kind: u64) -> bool {
        let kinds_str = match self.env.var("MESH_FEDERATED_KINDS") {
            Ok(val) => val.to_string(),
            Err(_) => return false,
        };

        if kinds_str.is_empty() {
            return false;
        }

        kinds_str
            .split(',')
            .filter_map(|s| s.trim().parse::<u64>().ok())
            .any(|k| k == kind)
    }
}

// ---------------------------------------------------------------------------
// NIP-56: Report processing
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    /// Process a kind-1984 report event.
    ///
    /// Extracts the `e` tag (reported event), `p` tag (reported pubkey), and
    /// reason from the `report` tag or content. Inserts into the `reports`
    /// table and triggers auto-hide if the threshold is reached.
    pub(crate) async fn process_report(&self, report_event: &NostrEvent) {
        // Extract the reported event ID from the `e` tag
        let reported_event_id = match filter::tag_value(report_event, "e") {
            Some(id) => id,
            None => return, // Invalid report: no `e` tag
        };

        // Extract the reported pubkey from the `p` tag
        let reported_pubkey = match filter::tag_value(report_event, "p") {
            Some(pk) => pk,
            None => return, // Invalid report: no `p` tag
        };

        // Extract reason from `report` tag first, fall back to content
        let reason = filter::tag_value(report_event, "report").unwrap_or_else(|| {
            if report_event.content.is_empty() {
                "other".to_string()
            } else {
                report_event.content.clone()
            }
        });

        // Separate structured reason from free-text
        let (reason_code, reason_text) = match reason.as_str() {
            r @ ("nudity" | "profanity" | "illegal" | "spam" | "impersonation") => {
                // Structured reason; content may hold additional free-text
                let text = if report_event.content.is_empty() {
                    None
                } else {
                    Some(report_event.content.as_str())
                };
                (r.to_string(), text)
            }
            _ => {
                // Free-text reason
                ("other".to_string(), Some(reason.as_str()))
            }
        };

        let _ = moderation::insert_report(
            &self.env,
            &report_event.id,
            &report_event.pubkey,
            &reported_event_id,
            &reported_pubkey,
            &reason_code,
            reason_text,
        )
        .await;
    }

    /// WI-2 + P0-4(a): mirror a kind-30910 (ban), 30911 (mute), 30915 (unban),
    /// or 30916 (unmute) event into the local `moderation_actions` table.
    /// Idempotent via `event_id` dedup -- re-receiving the same event is a
    /// no-op. Missing target pubkey (no `p` tag) silently drops the mirror.
    /// Unban/unmute rows are written as their own action rows (preserving
    /// signer + target + created_at) so `load_state` can apply latest-wins and
    /// cancel a prior ban/mute.
    pub(crate) async fn mirror_moderation_action(&self, event: &NostrEvent) {
        let Some(row) = moderation_row(event) else {
            return;
        };

        let Ok(db) = self.env.d1("DB") else {
            return;
        };

        let text = JsValue::from_str;
        let Ok(stmt) = db.prepare(MIRROR_MODERATION_SQL).bind(&[
            text(&row.id),
            text(row.action),
            text(&row.target),
            text(&event.pubkey),
            row.reason.map_or(JsValue::NULL, text),
            row.expires_at
                .map_or(JsValue::NULL, |v| JsValue::from_f64(v as f64)),
            text(&event.id),
            JsValue::from_f64(event.created_at as f64),
        ]) else {
            return;
        };
        let _ = stmt.run().await;
    }
}

// ---------------------------------------------------------------------------
// Phase C (write side): data-tier write validation tests
// ---------------------------------------------------------------------------
//
// The EVENT (write) gate for calendar kinds mirrors the READ projection. These
// tests drive the same decision the handler executes: the AUTHOR's projection
// tier for an RSVP's TARGET (resolved zone/venue from D1) feeds `project_tier`,
// then `rsvp_write_permitted` accepts only `Full`; a zone-tagged calendar event
// feeds `calendar_write_permitted` with the author's resolved write access. The
// D1 lookups themselves are exercised by integration tests; here we pin the
// pure decision boundary that those lookups feed into.
#[cfg(test)]
mod count_auth_tests {
    //! Read-authorization gate shared by REQ and COUNT. COUNT previously called
    //! `query_events` directly with no gating, leaking existence/counts of sealed
    //! DMs and zone-private content; it now routes through this same gate.
    use super::*;

    fn filter(json: serde_json::Value) -> NostrFilter {
        serde_json::from_value(json).expect("valid filter")
    }

    fn wrap(recipient: &str) -> NostrEvent {
        serde_json::from_value(serde_json::json!({
            "id": "0".repeat(64), "pubkey": "e".repeat(64), "created_at": 1, "kind": 1059,
            "tags": [["p", recipient]], "content": "x", "sig": "0".repeat(128)
        }))
        .expect("valid event")
    }

    #[test]
    fn wrap_is_readable_only_by_its_recipient() {
        let ev = wrap(&"a".repeat(64));
        assert!(gift_wrap_readable_by(&ev, Some(&"a".repeat(64))));
        assert!(
            gift_wrap_readable_by(&ev, Some(&"A".repeat(64))),
            "case-insensitive"
        );
    }

    #[test]
    fn counter_example_other_viewers_and_anonymous_cannot_read_a_wrap() {
        let ev = wrap(&"a".repeat(64));
        assert!(!gift_wrap_readable_by(&ev, Some(&"b".repeat(64))));
        assert!(!gift_wrap_readable_by(&ev, None));
    }

    #[test]
    fn counter_example_wrap_without_a_recipient_is_unreadable() {
        let mut ev = wrap(&"a".repeat(64));
        ev.tags.clear();
        assert!(!gift_wrap_readable_by(&ev, Some(&"a".repeat(64))));
    }

    #[test]
    fn non_wrap_kinds_are_unaffected() {
        let mut ev = wrap(&"a".repeat(64));
        ev.kind = 1;
        assert!(gift_wrap_readable_by(&ev, None));
        assert!(gift_wrap_readable_by(&ev, Some(&"b".repeat(64))));
    }

    #[test]
    fn a_kindless_filter_is_not_stopped_by_the_filter_gate_so_the_event_check_must_hold() {
        // Documents the gap this check closes: the filter gate passes it through.
        let filters = vec![filter(serde_json::json!({ "authors": ["e".repeat(64)] }))];
        assert!(NostrRelayDO::gate_kind_1059_filters(filters, &None).is_some());
        assert!(!gift_wrap_readable_by(&wrap(&"a".repeat(64)), None));
    }

    #[test]
    fn non_dm_filter_passes_through_unauthenticated() {
        let filters = vec![filter(serde_json::json!({ "kinds": [1] }))];
        assert!(NostrRelayDO::gate_kind_1059_filters(filters, &None).is_some());
    }

    #[test]
    fn kind_1059_rejected_when_unauthenticated() {
        let filters = vec![filter(serde_json::json!({ "kinds": [1059] }))];
        // Deny-by-default: an unauthenticated COUNT/REQ for sealed DMs is rejected.
        assert!(NostrRelayDO::gate_kind_1059_filters(filters, &None).is_none());
    }

    #[test]
    fn kind_1059_injects_p_tag_for_authed_pubkey() {
        let pk = "a".repeat(64);
        let filters = vec![filter(serde_json::json!({ "kinds": [1059] }))];
        let out = NostrRelayDO::gate_kind_1059_filters(filters, &Some(pk.clone()))
            .expect("authed kind-1059 read allowed");
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!([pk])));
    }

    #[test]
    fn kind_1059_overrides_client_supplied_p_tag() {
        let pk = "a".repeat(64);
        let attacker_target = "b".repeat(64);
        let filters = vec![filter(
            serde_json::json!({ "kinds": [1059], "#p": [attacker_target] }),
        )];
        let out = NostrRelayDO::gate_kind_1059_filters(filters, &Some(pk.clone()))
            .expect("authed kind-1059 read allowed");
        // The #p constraint must be rebound to the authed pubkey so a client
        // cannot count/read another user's sealed DMs.
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!([pk])));
    }
}

#[cfg(test)]
mod governance_projection_tests {
    //! COM-16 / F3: the 31403 ActionResponse projection routes non-binary
    //! outcomes through the tested `DecisionOrchestrator`. These exercise the
    //! pure `plan_action_response` seam — the worker-side assembly of a
    //! `CaseSnapshot` from a D1 row plus the orchestrator call — without a live
    //! D1. The env-bound read/write in `project_action_response` is a thin shell
    //! over this.
    use super::*;
    use nostr_bbs_core::governance::broker::{CaseState, OrchestrationError};

    fn open_case_row() -> BrokerCaseRow {
        BrokerCaseRow {
            category: "manual_submission".into(),
            state: "open".into(),
            effective_tier: None,
            nostr_event_id: Some("r".repeat(64)),
            created_by: "agent-alice".into(),
            from_share_state: None,
            to_share_state: None,
        }
    }

    #[test]
    fn delegate_response_reaches_delegated_not_under_review() {
        let row = open_case_row();
        let proj = plan_action_response(
            "case-1",
            Some(&row),
            &"e".repeat(64),
            r#"{"action":"delegate","delegate_to":"human-carol","reasoning":"reassign"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("delegate projects");
        assert_eq!(proj.outcome, "delegate");
        assert_eq!(proj.outcome_detail.as_deref(), Some("human-carol"));
        assert_eq!(proj.new_state, CaseState::Delegated);
        // The falsification target for WP-4.
        assert_ne!(proj.new_state, CaseState::UnderReview);
    }

    #[test]
    fn promote_and_precedent_reach_matching_states() {
        let row = open_case_row();
        let promote = plan_action_response(
            "case-1",
            Some(&row),
            &"a".repeat(64),
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("promote projects");
        assert_eq!(promote.new_state, CaseState::Promoted);

        let precedent = plan_action_response(
            "case-1",
            Some(&open_case_row()),
            &"b".repeat(64),
            r#"{"action":"precedent","scope":"org-wide"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("precedent projects");
        assert_eq!(precedent.new_state, CaseState::Precedent);
    }

    #[test]
    fn binary_outcomes_reach_decided_with_no_detail() {
        let proj = plan_action_response(
            "case-1",
            Some(&open_case_row()),
            &"c".repeat(64),
            r#"{"action":"approve","reasoning":"ok"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("approve projects");
        assert_eq!(proj.new_state, CaseState::Decided);
        assert_eq!(proj.outcome_detail, None);
    }

    #[test]
    fn absent_case_row_stays_unresolved_until_request_projects() {
        // An early response must not invent a request case.
        let proj = plan_action_response(
            "case-unknown",
            None,
            &"d".repeat(64),
            r#"{"action":"reject","reasoning":"no"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect_err("missing request cannot project");
        assert!(matches!(
            proj,
            OrchestrationError::ShareTransitionRejected(_)
        ));
    }

    #[test]
    fn unknown_persisted_state_cannot_default_to_open() {
        let mut row = open_case_row();
        row.state = "corrupt".into();
        assert!(plan_action_response(
            "case-1",
            Some(&row),
            &"c".repeat(64),
            r#"{"action":"approve"}"#,
            "human-bob",
            None,
            2000
        )
        .is_err());
    }

    #[test]
    fn terminal_case_row_rejects_second_response() {
        let mut row = open_case_row();
        row.state = "decided".into();
        let err = plan_action_response(
            "case-1",
            Some(&row),
            &"f".repeat(64),
            r#"{"action":"approve","reasoning":"again"}"#,
            "human-bob",
            None,
            2_000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OrchestrationError::Case(
                nostr_bbs_core::governance::broker::CaseError::AlreadyTerminal(_)
            )
        ));
    }

    #[test]
    fn malformed_response_is_rejected() {
        let err = plan_action_response(
            "case-1",
            Some(&open_case_row()),
            &"0".repeat(64),
            r#"{"action":"escalate"}"#,
            "human-bob",
            None,
            2_000,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OrchestrationError::ShareTransitionRejected(_)
        ));
    }

    // ── F6: supersession-authority projection (DDD §7a) ──────────────────
    //
    // These exercise the pure `plan_supersession` seam — the worker-side
    // authority computation + aggregate supersede — that the env-bound
    // `project_supersession` shell wraps. The ingest-time gate
    // (`supersession_gate::admit`) runs the same plan over the same ranks
    // before storage, so an unauthorised supersession is rejected here exactly
    // as the relay rejects it before save (canon §7a.4: "an unauthorised
    // supersede rejected by RelayGovernanceGate").

    /// admin-rank = 3 (`governance_role_rank("admin")`); owner-rank = 4.
    const ADMIN_RANK: u8 = 3;
    const OWNER_RANK: u8 = 4;

    /// A `decided` case created by `agent-alice`, the shape most tests act on.
    fn decided_row() -> BrokerCaseRow {
        BrokerCaseRow {
            state: "decided".into(),
            ..open_case_row()
        }
    }

    /// The context for a supersession of an effective decision on `row`'s own
    /// case, `case-1`.
    fn ctx(row: &BrokerCaseRow) -> SupersessionContext<'_> {
        SupersessionContext {
            case_id: "case-1",
            superseded_case_id: "case-1",
            superseded_by: None,
            case_row: Some(row),
        }
    }

    /// Plan bob superseding his own decision with a reasoned reject.
    fn plan_bob(
        content: &str,
        ctx: &SupersessionContext<'_>,
    ) -> std::result::Result<SupersessionProjection, SupersessionError> {
        plan_supersession(
            &"b".repeat(64),
            Some(&"a".repeat(64)),
            content,
            "human-bob",
            "human-bob",
            ADMIN_RANK,
            ADMIN_RANK,
            ctx,
            3_000,
        )
    }

    const REASONED: &str = r#"{"action":"reject","reasoning":"revoked"}"#;

    #[test]
    fn supersede_citing_decision_on_other_case_is_refused() {
        let row = decided_row();
        let mut c = ctx(&row);
        c.superseded_case_id = "case-other";
        assert_eq!(plan_bob(REASONED, &c), Err(SupersessionError::CaseMismatch));
    }

    #[test]
    fn supersede_of_already_superseded_decision_is_refused() {
        let row = decided_row();
        let mut c = ctx(&row);
        c.superseded_by = Some("dec-later");
        assert_eq!(
            plan_bob(REASONED, &c),
            Err(SupersessionError::TargetAlreadySuperseded)
        );
    }

    #[test]
    fn supersede_of_open_or_under_review_case_is_refused() {
        for state in ["open", "under_review"] {
            let row = BrokerCaseRow {
                state: state.into(),
                ..open_case_row()
            };
            assert_eq!(
                plan_bob(REASONED, &ctx(&row)),
                Err(SupersessionError::StateNotSupersedable(state.into())),
                "{state}"
            );
        }
    }

    #[test]
    fn supersede_of_reopened_case_by_authorised_signer_is_accepted() {
        // Canon §7a.3: Reopened --(new 31403)--> Superseded, the appeal-then-overturn path.
        let row = BrokerCaseRow {
            state: "reopened".into(),
            ..open_case_row()
        };
        let proj = plan_bob(REASONED, &ctx(&row)).expect("reopened is supersedable");
        assert_eq!(proj.new_state, CaseState::Superseded);
    }

    #[test]
    fn every_supersedable_state_is_accepted() {
        for state in receipts::SUPERSEDABLE_STATES {
            let row = BrokerCaseRow {
                state: state.into(),
                ..open_case_row()
            };
            assert!(plan_bob(REASONED, &ctx(&row)).is_ok(), "{state}");
        }
    }

    #[test]
    fn system_supersession_of_high_tier_case_is_refused() {
        let system = r#"{"action":"reject","reasoning":"auto","decided_by":"system:whelk-gate"}"#;
        for tier in ["high", "critical"] {
            let row = BrokerCaseRow {
                effective_tier: Some(tier.into()),
                ..decided_row()
            };
            assert_eq!(
                plan_bob(system, &ctx(&row)),
                Err(SupersessionError::HumanRequired),
                "{tier}"
            );
        }
        // A human signer on a high case, and a machine on a medium case, pass.
        let high = BrokerCaseRow {
            effective_tier: Some("high".into()),
            ..decided_row()
        };
        assert!(plan_bob(REASONED, &ctx(&high)).is_ok());
        let medium = BrokerCaseRow {
            effective_tier: Some("medium".into()),
            ..decided_row()
        };
        assert!(plan_bob(system, &ctx(&medium)).is_ok());
    }

    #[test]
    fn supersede_with_missing_case_row_is_refused_not_creator_blank() {
        let row = decided_row();
        let c = SupersessionContext {
            case_row: None,
            ..ctx(&row)
        };
        assert_eq!(plan_bob(REASONED, &c), Err(SupersessionError::CaseMissing));
    }

    #[test]
    fn the_superseder_who_created_the_case_is_refused_as_self_review() {
        let row = BrokerCaseRow {
            created_by: "human-bob".into(),
            ..decided_row()
        };
        assert_eq!(
            plan_bob(REASONED, &ctx(&row)),
            Err(SupersessionError::SelfReview)
        );
    }

    #[test]
    fn supersession_tokens_are_the_documented_wire_strings() {
        let t = |e: SupersessionError| e.token();
        assert_eq!(
            t(SupersessionError::CaseMismatch),
            "supersession_case_mismatch"
        );
        assert_eq!(
            t(SupersessionError::StateNotSupersedable("open".into())),
            "supersession_state_not_supersedable:open"
        );
        assert_eq!(
            t(SupersessionError::CaseMissing),
            "supersession_case_missing"
        );
        assert_eq!(
            t(SupersessionError::HumanRequired),
            "supersession_human_required"
        );
        assert_eq!(t(SupersessionError::SelfReview), "self_review");
        assert_eq!(
            t(SupersessionError::TargetAlreadySuperseded),
            "supersession_target_already_superseded"
        );
        // The ingest gate's reasons are these tokens behind `blocked: `.
        assert_eq!(
            governance::SUPERSESSION_UNAUTHORISED,
            format!(
                "blocked: {}",
                t(SupersessionError::Unauthorised {
                    superseder: String::new()
                })
            )
        );
        assert_eq!(
            governance::SUPERSESSION_TARGET_ALREADY_SUPERSEDED,
            format!("blocked: {}", t(SupersessionError::TargetAlreadySuperseded))
        );
        assert_eq!(
            governance::SUPERSESSION_CASE_MISMATCH,
            format!("blocked: {}", t(SupersessionError::CaseMismatch))
        );
        assert_eq!(
            governance::SUPERSESSION_TARGET_MISSING,
            format!(
                "blocked: {}",
                t(SupersessionError::MissingSupersededDecision)
            )
        );
    }

    #[test]
    fn a_mark_naming_the_superseding_event_itself_is_its_own_claim() {
        // The relay takes the successor slot before storage, so at projection
        // the target already names this event; only another successor refuses.
        let row = decided_row();
        let own = decision_id_for_event(&"b".repeat(64));
        let mut c = ctx(&row);
        c.superseded_by = Some(&own);
        assert!(plan_bob(REASONED, &c).is_ok());
        c.superseded_by = Some("dec-someone-else");
        assert_eq!(
            plan_bob(REASONED, &c),
            Err(SupersessionError::TargetAlreadySuperseded)
        );
    }

    #[test]
    fn authorised_supersede_by_original_signer_accepted() {
        let superseded_event = "a".repeat(64);
        let superseding_event = "b".repeat(64);
        // bob (the original signer) revokes his own prior Approve with a Reject.
        let proj = plan_supersession(
            &superseding_event,
            Some(&superseded_event),
            r#"{"action":"reject","reasoning":"revoked: grant no longer holds"}"#,
            "human-bob", // superseder
            "human-bob", // original signer — same ⇒ OriginalSigner authority
            ADMIN_RANK,  // original rank
            ADMIN_RANK,  // superseder rank
            &ctx(&decided_row()),
            3_000,
        )
        .expect("original signer may supersede");
        assert_eq!(proj.outcome, "reject");
        // The superseding decision references the one it supersedes (§7a.2).
        assert_eq!(
            proj.superseded_decision_id,
            decision_id_for_event(&superseded_event)
        );
        assert_eq!(proj.decision_id, decision_id_for_event(&superseding_event));
        // The case moves to Superseded (§7a.3).
        assert_eq!(proj.new_state, CaseState::Superseded);
    }

    #[test]
    fn authorised_supersede_by_higher_role_accepted() {
        let superseded_event = "a".repeat(64);
        let superseding_event = "c".repeat(64);
        // carol (owner, rank 4) supersedes bob's (admin, rank 3) decision.
        let proj = plan_supersession(
            &superseding_event,
            Some(&superseded_event),
            r#"{"action":"reject","reasoning":"overridden by governance"}"#,
            "human-carol",
            "human-bob",
            ADMIN_RANK,
            OWNER_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .expect("higher role may supersede");
        assert_eq!(proj.new_state, CaseState::Superseded);
    }

    #[test]
    fn unauthorised_supersede_by_equal_role_rejected() {
        let superseded_event = "a".repeat(64);
        let superseding_event = "d".repeat(64);
        // mallory (a different admin, equal rank) may NOT supersede bob's
        // decision — the authority gradient is not collapsed (§7a.1).
        let err = plan_supersession(
            &superseding_event,
            Some(&superseded_event),
            r#"{"action":"reject","reasoning":"I disagree"}"#,
            "human-mallory",
            "human-bob",
            ADMIN_RANK,
            ADMIN_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .unwrap_err();
        assert_eq!(
            err,
            SupersessionError::Unauthorised {
                superseder: "human-mallory".into()
            }
        );
    }

    #[test]
    fn unauthorised_supersede_by_lower_role_rejected() {
        let superseded_event = "a".repeat(64);
        let superseding_event = "e".repeat(64);
        // A lower-rank different signer is rejected.
        let err = plan_supersession(
            &superseding_event,
            Some(&superseded_event),
            r#"{"action":"reject","reasoning":"nope"}"#,
            "human-dave",
            "human-carol",
            OWNER_RANK, // original outranks superseder
            ADMIN_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .unwrap_err();
        assert!(matches!(err, SupersessionError::Unauthorised { .. }));
    }

    #[test]
    fn supersede_without_reason_rejected() {
        let superseded_event = "a".repeat(64);
        let superseding_event = "f".repeat(64);
        let err = plan_supersession(
            &superseding_event,
            Some(&superseded_event),
            r#"{"action":"reject"}"#, // no reasoning field
            "human-bob",
            "human-bob",
            ADMIN_RANK,
            ADMIN_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .unwrap_err();
        assert_eq!(err, SupersessionError::MissingReason);
    }

    #[test]
    fn supersede_without_referenced_event_rejected() {
        let err = plan_supersession(
            &"b".repeat(64),
            None, // no supersedes e-tag target
            r#"{"action":"reject","reasoning":"x"}"#,
            "human-bob",
            "human-bob",
            ADMIN_RANK,
            ADMIN_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .unwrap_err();
        assert_eq!(err, SupersessionError::MissingSupersededDecision);
    }

    #[test]
    fn supersession_chain_renders_effective_and_superseded_decisions() {
        // Two supersessions chained: dec(A) --superseded_by--> dec(B)
        // --superseded_by--> dec(C). The projection expresses the chain via the
        // superseding row's prior_decision_id link + the superseded row's
        // superseded_by mark; the client renders the newest as effective and the
        // earlier ones as history. Here we assert the projection produces the
        // chain data a renderer consumes.
        let ev_a = "a".repeat(64);
        let ev_b = "b".repeat(64);
        let ev_c = "c".repeat(64);
        let dec_a = decision_id_for_event(&ev_a);
        let dec_b = decision_id_for_event(&ev_b);
        let dec_c = decision_id_for_event(&ev_c);

        // B supersedes A (original signer bob).
        let first = plan_supersession(
            &ev_b,
            Some(&ev_a),
            r#"{"action":"reject","reasoning":"revoke"}"#,
            "human-bob",
            "human-bob",
            ADMIN_RANK,
            ADMIN_RANK,
            &ctx(&decided_row()),
            3_000,
        )
        .expect("B supersedes A");
        assert_eq!(first.decision_id, dec_b);
        assert_eq!(first.superseded_decision_id, dec_a);
        assert_eq!(first.new_state, CaseState::Superseded);

        // C supersedes B (higher-role owner carol) — forward-chaining (§7a.3).
        let second = plan_supersession(
            &ev_c,
            Some(&ev_b),
            r#"{"action":"approve","reasoning":"re-granted on review"}"#,
            "human-carol",
            "human-bob",
            ADMIN_RANK,
            OWNER_RANK,
            &ctx(&decided_row()),
            3_100,
        )
        .expect("C supersedes B");
        assert_eq!(second.decision_id, dec_c);
        assert_eq!(second.superseded_decision_id, dec_b);
        // The effective decision is the newest (C); A and B are retained history.
        assert_eq!(second.new_state, CaseState::Superseded);
        assert_eq!(second.outcome, "approve");
    }
}

#[cfg(test)]
mod appeal_projection_tests {
    //! Appeal standing (DDD §7a.2). The pure `plan_appeal` seam and the
    //! `APPEAL_REOPEN_SQL` statement, run against SQLite built from the DDL
    //! `ensure_schema` applies.
    use super::receipts::test_support::{governance_db, seed_case, seed_decision};
    use super::receipts::APPEAL_REOPEN_SQL;
    use super::*;

    fn row(state: &str, created_by: &str) -> BrokerCaseRow {
        BrokerCaseRow {
            category: "manual_submission".into(),
            state: state.into(),
            effective_tier: None,
            nostr_event_id: Some("r".repeat(64)),
            created_by: created_by.into(),
            from_share_state: None,
            to_share_state: None,
        }
    }

    #[test]
    fn plan_appeal_refuses_non_requester() {
        let r = row("decided", "agent-alice");
        assert_eq!(
            plan_appeal("agent-mallory", "case-1", Some(&r), Some("case-1")),
            Err(AppealRefusal::NoStanding)
        );
    }

    #[test]
    fn plan_appeal_accepts_the_requester_case_insensitively() {
        let r = row("decided", "AGENT-Alice");
        assert_eq!(
            plan_appeal("agent-alice", "case-1", Some(&r), Some("case-1")),
            Ok(())
        );
    }

    #[test]
    fn plan_appeal_refuses_decision_from_another_case() {
        let r = row("decided", "agent-alice");
        assert_eq!(
            plan_appeal("agent-alice", "case-1", Some(&r), Some("case-2")),
            Err(AppealRefusal::TargetMismatch)
        );
        assert_eq!(
            plan_appeal("agent-alice", "case-1", Some(&r), None),
            Err(AppealRefusal::TargetMissing)
        );
    }

    #[test]
    fn plan_appeal_refuses_open_case() {
        let r = row("open", "agent-alice");
        let err = plan_appeal("agent-alice", "case-1", Some(&r), Some("case-1")).unwrap_err();
        assert_eq!(err, AppealRefusal::NotAppealable("open".into()));
        assert_eq!(err.token(), "case_not_appealable:open");
    }

    #[test]
    fn plan_appeal_refuses_a_missing_case() {
        assert_eq!(
            plan_appeal("agent-alice", "case-1", None, Some("case-1")),
            Err(AppealRefusal::CaseMissing)
        );
    }

    #[test]
    fn appeal_tokens_are_the_documented_wire_strings() {
        assert_eq!(AppealRefusal::NoStanding.token(), "appeal_no_standing");
        assert_eq!(
            AppealRefusal::TargetMissing.token(),
            "appeal_target_missing"
        );
        assert_eq!(
            AppealRefusal::TargetMismatch.token(),
            "appeal_target_mismatch"
        );
        assert_eq!(AppealRefusal::CaseMissing.token(), "case_missing");
    }

    fn reopen(conn: &rusqlite::Connection, appellant: &str, decision: &str) -> usize {
        conn.execute(
            APPEAL_REOPEN_SQL,
            rusqlite::params![5_000, "case-1", appellant, decision],
        )
        .unwrap()
    }

    fn state(conn: &rusqlite::Connection) -> String {
        conn.query_row(
            "SELECT state FROM broker_cases WHERE id = 'case-1'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn decided() -> rusqlite::Connection {
        let conn = governance_db();
        seed_case(&conn, "case-1", "decided", "agent-alice", None);
        seed_decision(&conn, "dec-1", "case-1", "human-bob");
        conn
    }

    #[test]
    fn appeal_sql_reopens_decided_case_for_requester() {
        let conn = decided();
        assert_eq!(reopen(&conn, "agent-alice", "dec-1"), 1);
        assert_eq!(state(&conn), "reopened");
        // Case-insensitive on the requester, as plan_appeal.
        let conn = decided();
        assert_eq!(reopen(&conn, "AGENT-ALICE", "dec-1"), 1);
    }

    #[test]
    fn appeal_sql_leaves_case_untouched_for_other_appellant() {
        let conn = decided();
        assert_eq!(reopen(&conn, "agent-mallory", "dec-1"), 0);
        assert_eq!(state(&conn), "decided");
    }

    #[test]
    fn appeal_sql_requires_cited_decision_on_same_case() {
        let conn = decided();
        seed_case(&conn, "case-2", "decided", "agent-alice", None);
        seed_decision(&conn, "dec-2", "case-2", "human-bob");
        assert_eq!(
            reopen(&conn, "agent-alice", "dec-2"),
            0,
            "decision of case-2"
        );
        assert_eq!(
            reopen(&conn, "agent-alice", "dec-none"),
            0,
            "no such decision"
        );
        assert_eq!(state(&conn), "decided");
    }

    #[test]
    fn appeal_sql_does_not_reopen_a_non_terminal_case() {
        let conn = governance_db();
        seed_case(&conn, "case-1", "open", "agent-alice", None);
        seed_decision(&conn, "dec-1", "case-1", "human-bob");
        assert_eq!(reopen(&conn, "agent-alice", "dec-1"), 0);
        assert_eq!(state(&conn), "open");
    }

    fn appeal(tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: "e".repeat(64),
            pubkey: "p".repeat(64),
            created_at: 1,
            kind: governance::KIND_ACTION_REQUEST,
            tags,
            content: String::new(),
            sig: "s".repeat(128),
        }
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn appeal_with_d_equal_case_is_refused_at_ingest() {
        let target = "a".repeat(64);
        let marked = tag(&["e", &target, "", "appeal"]);
        // d == case: would replace the requester's own request (NIP-33).
        assert!(appeal_shape_refused(&appeal(vec![
            tag(&["d", "case-1"]),
            tag(&["case", "case-1"]),
            marked.clone()
        ])));
        // No case tag at all.
        assert!(appeal_shape_refused(&appeal(vec![
            tag(&["d", "case-1"]),
            marked.clone()
        ])));
        // A fresh appeal id and a named case is well-shaped.
        assert!(!appeal_shape_refused(&appeal(vec![
            tag(&["d", "appeal-9"]),
            tag(&["case", "case-1"]),
            marked
        ])));
    }
}

#[cfg(test)]
mod write_gate_tests {
    use super::super::calendar_projection::{
        project_tier, Projection, COHORT_BUSINESS, COHORT_FAMILY, COHORT_FRIENDS, ZONE_BUSINESS,
        ZONE_FAMILY,
    };
    use super::*;

    fn cohorts(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Helper: compute the author's RSVP write decision exactly as `handle_event`
    /// does — resolved target (zone, venue) + author cohorts → tier → permitted.
    fn rsvp_decision(
        author_cohorts: &[String],
        author_cohort_admin: bool,
        target_zone: &str,
        target_venue: Option<&str>,
    ) -> bool {
        let tier = project_tier(
            author_cohorts,
            target_zone,
            target_venue,
            false,
            author_cohort_admin,
        );
        rsvp_write_permitted(&tier)
    }

    // ---- RSVP write gate (kind 31925) --------------------------------------

    #[test]
    fn friends_author_rsvp_to_business_venue_target_rejected() {
        // EVIDENCE replay: a friends-cohort author RSVPs to a business-zone event
        // she only sees as free/busy (business@primary venue). Author tier =
        // FreeBusy ⇒ write rejected.
        assert!(
            !rsvp_decision(
                &cohorts(&[COHORT_FRIENDS]),
                false,
                ZONE_BUSINESS,
                Some("primary"),
            ),
            "friends author must not RSVP to a business target she only sees as free/busy"
        );
        // Off-site business target (no shared venue): friends tier = Omit ⇒ reject.
        assert!(!rsvp_decision(
            &cohorts(&[COHORT_FRIENDS]),
            false,
            ZONE_BUSINESS,
            None
        ));
    }

    #[test]
    fn family_author_rsvp_to_business_target_accepted() {
        // family tier is Full on every zone, including business ⇒ RSVP permitted.
        assert!(rsvp_decision(
            &cohorts(&[COHORT_FAMILY]),
            false,
            ZONE_BUSINESS,
            Some("primary"),
        ));
        assert!(rsvp_decision(
            &cohorts(&[COHORT_FAMILY]),
            false,
            ZONE_BUSINESS,
            None
        ));
    }

    #[test]
    fn owner_admin_author_rsvp_accepted() {
        // Admin author (cohort_admin flag) → project_tier short-circuits to Full,
        // regardless of target zone ⇒ permitted. (A non-cohort author flagged
        // admin in the handler bypasses this gate entirely; this asserts the tier
        // short-circuit for the cohort-admin path.)
        assert!(rsvp_decision(&[], true, ZONE_FAMILY, None));
        assert!(rsvp_decision(&[], true, ZONE_BUSINESS, Some("primary")));
    }

    #[test]
    fn business_author_rsvp_to_own_business_zone_accepted() {
        // A business author RSVPing to a business-zone target sees it Full ⇒ ok.
        assert!(rsvp_decision(
            &cohorts(&[COHORT_BUSINESS]),
            false,
            ZONE_BUSINESS,
            None
        ));
        // ...but a business author RSVPing to a FAMILY target sees Omit ⇒ reject.
        assert!(!rsvp_decision(
            &cohorts(&[COHORT_BUSINESS]),
            false,
            ZONE_FAMILY,
            None
        ));
    }

    #[test]
    fn rsvp_write_permitted_only_on_full_tier() {
        assert!(rsvp_write_permitted(&Projection::Full));
        assert!(!rsvp_write_permitted(&Projection::FreeBusy));
        assert!(!rsvp_write_permitted(&Projection::Omit));
    }

    // ---- Calendar event write gate (kind 31922/31923) ----------------------

    #[test]
    fn calendar_write_into_non_member_zone_rejected() {
        // Zone-tagged event, author lacks write access ⇒ rejected.
        assert!(!calendar_write_permitted(Some(ZONE_BUSINESS), false));
    }

    #[test]
    fn calendar_write_into_member_zone_accepted() {
        // Zone-tagged event, author holds write access ⇒ accepted.
        assert!(calendar_write_permitted(Some(ZONE_BUSINESS), true));
    }

    #[test]
    fn untagged_calendar_event_keeps_prior_behaviour() {
        // No zone tag → unscoped → permitted regardless of zone-write resolution.
        assert!(calendar_write_permitted(None, false));
        assert!(calendar_write_permitted(None, true));
    }

    // ---- Kanban gates (kinds 30301/30302, kanban-scoped 31402) --------------

    #[test]
    fn case_upsert_follows_a_repost_only_within_its_guards() {
        // Behaviour is exercised against SQLite with the relay migrations
        // (re-post after sweep, older re-post, other author, decided case);
        // these pin the guards so none is dropped silently.
        let sql = super::CASE_UPSERT_SQL;
        assert!(sql.contains("ON CONFLICT (id) DO UPDATE SET"));
        assert!(sql.contains("nostr_event_id = excluded.nostr_event_id"));
        assert!(sql.contains("broker_cases.created_by = excluded.created_by"));
        assert!(sql.contains("broker_cases.state IN ('open', 'under_review', 'reopened')"));
        assert!(sql.contains("COALESCE"));
        for frozen in [
            "created_at = excluded",
            "created_by = excluded.created_by,",
            "calibration_sample = excluded",
            "probe_digest = excluded",
        ] {
            assert!(!sql.contains(frozen), "{frozen} must not be updated");
        }
    }

    #[test]
    fn kind_9_counts_as_a_post() {
        for k in [1, 7, 9, 40, 42, KIND_REPORT_NIP56] {
            assert!(counts_as_post(k), "kind {k} must count");
        }
        assert!(!counts_as_post(41));
        assert!(!counts_as_post(1059));
    }

    #[test]
    fn kanban_kinds_are_write_gated() {
        // The write path reuses the calendar zone predicate: zone-tagged needs
        // write access, untagged is unscoped.
        assert!(!calendar_write_permitted(Some("family"), false));
        assert!(calendar_write_permitted(Some("family"), true));
        assert!(calendar_write_permitted(None, false));
    }

    #[test]
    fn kanban_approval_request_exempt_from_agent_registry_gate() {
        // A 31402 tagged `k=30302` is the member-initiated kanban approval ask
        // — exempt from the agent-registry gate. Any other 31402 stays gated.
        let kanban_req = mk_event(
            31402,
            vec![
                vec!["d".into(), "x".into()],
                vec!["k".into(), "30302".into()],
            ],
        );
        assert!(nostr_bbs_core::is_kanban_approval_request(&kanban_req));

        let plain_req = mk_event(31402, vec![vec!["d".into(), "x".into()]]);
        assert!(!nostr_bbs_core::is_kanban_approval_request(&plain_req));
        // Wrong k value is not kanban either.
        let wrong_k = mk_event(
            31402,
            vec![vec!["d".into(), "x".into()], vec!["k".into(), "1".into()]],
        );
        assert!(!nostr_bbs_core::is_kanban_approval_request(&wrong_k));
        // A 31403 response never matches (admin-only path unchanged).
        let response = mk_event(31403, vec![vec!["k".into(), "30302".into()]]);
        assert!(!nostr_bbs_core::is_kanban_approval_request(&response));
    }

    // ---- NIP-59 gift-wrap (kind 1059) recipient routing --------------------
    //
    // The handler's recipient gate is `is_whitelisted(recipient)`, which needs a
    // `worker::Env` / D1 and so cannot run in isolation. These tests pin the PURE
    // decision the handler feeds into that lookup: `gift_wrap_recipient` resolves
    // the principal the membership check is applied to. `Some(pk)` ⇒ the gate runs
    // against `pk` (admitted iff whitelisted); `None` ⇒ fail-closed reject; for a
    // normal kind ⇒ `None`, so the author `is_whitelisted` branch runs as before.

    fn mk_event(kind: u64, tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: "00".repeat(32),
            pubkey: "ab".repeat(32),
            created_at: 0,
            kind,
            tags,
            content: String::new(),
            sig: "cd".repeat(64),
        }
    }

    fn p(hex: &str) -> Vec<String> {
        vec!["p".to_string(), hex.to_string()]
    }

    #[test]
    fn gift_wrap_with_p_tag_routes_membership_to_recipient() {
        // kind-1059 carrying a #p recipient ⇒ gate that recipient (not the
        // ephemeral author). The handler then admits iff that recipient is
        // whitelisted; here we pin the recipient resolution + the boolean gate.
        let recipient = "11".repeat(32);
        let ev = mk_event(GIFT_WRAP_KIND, vec![p(&recipient)]);
        assert_eq!(
            gift_wrap_recipient(&ev).as_deref(),
            Some(recipient.as_str())
        );
        // Whitelisted recipient ⇒ admitted; non-whitelisted ⇒ rejected.
        let admitted = |whitelisted: bool| gift_wrap_recipient(&ev).is_some() && whitelisted;
        assert!(admitted(true));
        assert!(!admitted(false));
    }

    #[test]
    fn gift_wrap_without_or_empty_p_tag_rejected() {
        // No #p tag ⇒ no resolvable recipient ⇒ fail-closed reject.
        let ev_missing = mk_event(GIFT_WRAP_KIND, vec![vec!["e".to_string(), "ff".repeat(32)]]);
        assert_eq!(gift_wrap_recipient(&ev_missing), None);
        // Empty #p value ⇒ treated as absent ⇒ reject.
        let ev_empty = mk_event(GIFT_WRAP_KIND, vec![p("")]);
        assert_eq!(gift_wrap_recipient(&ev_empty), None);
    }

    #[test]
    fn normal_kind_does_not_route_to_recipient_gate() {
        // A normal kind (e.g. kind-1) with a #p tag is NOT recipient-gated; the
        // author `is_whitelisted` branch still applies (gift_wrap_recipient → None).
        let ev = mk_event(1, vec![p(&"22".repeat(32))]);
        assert_eq!(gift_wrap_recipient(&ev), None);
    }
}

// ---------------------------------------------------------------------------
// ADR-099: revocable device-key access resolution tests
// ---------------------------------------------------------------------------
//
// The async `device_link` / `effective_pubkey` / `is_whitelisted` methods need
// a `worker::Env` / D1 and cannot run in isolation. These tests pin the PURE
// decision the handler feeds those lookups into:
//   - `effective_principal` resolves the principal access derives from (the
//     device→owner mapping, gated). This is the exact function the async
//     `effective_pubkey` calls after resolving `device_link(pubkey)` from D1.
//   - `access_admitted` replays the write-gate boolean the handler computes:
//     `is_whitelisted(effective_principal(author, owner, enabled))`.
// The D1 `device_link` query (missing-table → None) and the env gate read are
// exercised by integration tests against a real D1; here we pin the resolution
// and the access boundary those feed.
#[cfg(test)]
mod device_key_tests {
    use super::*;

    #[test]
    fn sanctions_cover_the_device_key_and_its_owner() {
        assert_eq!(sanction_subjects("d", "o"), vec!["d", "o"]);
        assert_eq!(sanction_subjects("d", "d"), vec!["d"]);
    }

    #[test]
    fn creator_recorded_as_the_device_key_still_matches_via_the_raw_key() {
        let subjects = sanction_subjects("device", "owner");
        assert!(creator_matches("device", &subjects));
        assert!(creator_matches("owner", &subjects));
        assert!(!creator_matches("someone-else", &subjects));
    }

    #[test]
    fn gift_wraps_skip_the_owner_lookup() {
        assert!(!needs_owner_lookup(GIFT_WRAP_KIND));
        assert!(needs_owner_lookup(1));
        assert!(needs_owner_lookup(30910));
    }

    const DEVICE: &str = "de";
    const OWNER: &str = "01";
    const OTHER: &str = "99";

    fn dev() -> String {
        DEVICE.repeat(32)
    }
    fn owner() -> String {
        OWNER.repeat(32)
    }

    // ---- pure resolution: effective_principal -----------------------------

    #[test]
    fn device_resolves_to_owner_when_enabled() {
        // Registered, non-revoked device row (device_owner → Some(owner)) and the
        // feature on ⇒ the session acts as the OWNER for access.
        assert_eq!(
            effective_principal(&dev(), Some(&owner()), true),
            owner(),
            "an enabled, registered device key must resolve to its owner"
        );
    }

    #[test]
    fn revoked_or_unknown_device_resolves_to_self() {
        // A revoked row (`effective_pubkey` drops it), an unknown pubkey and a
        // missing table all reach here as `None` ⇒ identity passthrough.
        assert_eq!(effective_principal(&dev(), None, true), dev());
    }

    #[test]
    fn gate_off_is_identity_passthrough() {
        // DEVICE_KEYS_ENABLED off ⇒ even a known device→owner mapping is ignored;
        // the device key is just an unknown pubkey, current behaviour unchanged.
        assert_eq!(effective_principal(&dev(), Some(&owner()), false), dev());
        // And a non-device pubkey is of course unchanged too.
        assert_eq!(effective_principal(&dev(), None, false), dev());
    }

    // ---- access decision: write-gate allowlist replay ---------------------
    //
    // The handler admits a (non-gift-wrap) event iff
    // `is_whitelisted(effective_pubkey(author))`. We model `is_whitelisted` as a
    // membership set and replay the exact composition.

    /// Replay of the handler's write-gate: admit iff the EFFECTIVE principal is
    /// whitelisted. `whitelisted` models the `is_whitelisted` D1 set.
    fn access_admitted(
        author: &str,
        device_owner: Option<&str>,
        enabled: bool,
        whitelisted: &[String],
    ) -> bool {
        let principal = effective_principal(author, device_owner, enabled);
        whitelisted.contains(&principal)
    }

    #[test]
    fn device_event_admitted_iff_owner_whitelisted() {
        // Owner IS whitelisted, device is NOT ⇒ enabled device event admitted
        // under the owner's allowlist.
        let wl = vec![owner()];
        assert!(
            access_admitted(&dev(), Some(&owner()), true, &wl),
            "device-authored event must be admitted when its owner is whitelisted"
        );
    }

    #[test]
    fn device_event_rejected_when_owner_not_whitelisted() {
        // Owner NOT whitelisted ⇒ rejected even though it is a valid device row.
        let wl = vec![OTHER.repeat(32)];
        assert!(!access_admitted(&dev(), Some(&owner()), true, &wl));
    }

    #[test]
    fn device_event_rejected_when_gate_off_even_if_owner_whitelisted() {
        // Gate off ⇒ the device pubkey itself is checked. Owner whitelisted but
        // device not ⇒ rejected. This is the "fully inert" guarantee: a device
        // key is just an unknown pubkey.
        let wl = vec![owner()];
        assert!(!access_admitted(&dev(), Some(&owner()), false, &wl));
    }

    #[test]
    fn revoked_device_rejected_even_when_enabled() {
        // Revoked ⇒ `device_owner` is None ⇒ the device pubkey is checked, not
        // the owner ⇒ rejected (owner whitelisted but device not).
        let wl = vec![owner()];
        assert!(!access_admitted(&dev(), None, true, &wl));
    }

    #[test]
    fn non_device_author_unchanged() {
        // An ordinary author (no device row) is checked against itself in both
        // gate states — no behaviour change for the common path.
        let author = "ab".repeat(32);
        let wl = vec![author.clone()];
        assert!(access_admitted(&author, None, true, &wl));
        assert!(access_admitted(&author, None, false, &wl));
        // ...and a non-whitelisted ordinary author is rejected, gate on or off.
        let wl_empty: Vec<String> = vec![];
        assert!(!access_admitted(&author, None, true, &wl_empty));
        assert!(!access_admitted(&author, None, false, &wl_empty));
    }
}

#[cfg(test)]
mod augmentation_boundary_tests {
    //! ADR-2011 / EXP-AC-003, EXP-AC-006: the relay's own share of the
    //! augmentation-conditions work — the effective tier it stamps on a case,
    //! the default it folds an unlabelled request to, the delegation admission
    //! gate, and the human-resolution guard on a high/critical case. All of it
    //! sits behind pure seams so it is exercised without a live D1, exactly as
    //! `governance_projection_tests` does for the decision projection.
    use super::*;
    use nostr_bbs_core::governance::{Reversibility, Stakes, Verifiability};

    /// Stands in for the relay operator's `CALIBRATION_SELECTION_KEY`. Sampling
    /// is keyed precisely so a requesting agent cannot predict it from the `d`
    /// tag it chose.
    const KEY: &[u8] = b"relay-selection-secret";

    fn tag(name: &str, value: &str) -> Vec<String> {
        vec![name.to_string(), value.to_string()]
    }

    fn panel_tags(v: &str, r: &str, s: &str) -> Vec<Vec<String>> {
        vec![
            tag("d", "panel-1"),
            tag(governance::TAG_TP_VERIFIABILITY, v),
            tag(governance::TAG_TP_REVERSIBILITY, r),
            tag(governance::TAG_TP_STAKES, s),
        ]
    }

    // ── Effective tier at projection time ───────────────────────────────

    /// EXP-AC-003: an unlabelled 31402 projects with the NIP-11 advertised
    /// default tier, not with the accidental `Medium` of an absent tag.
    #[test]
    fn unlabelled_request_projects_with_the_advertised_default() {
        for default in [RiskTier::Low, RiskTier::Medium, RiskTier::High] {
            let boundary = plan_request_boundary(
                "case-1",
                "agent",
                &[tag("d", "case-1")],
                "{}",
                None,
                default,
                KEY,
            );
            assert_eq!(boundary.effective, default);
            assert_eq!(boundary.declared, None);
            assert_eq!(boundary.props, None);
        }
    }

    /// The counter-example: a request claiming `reversible` against a panel
    /// declaring `irreversible` does not lower the boundary.
    #[test]
    fn request_tag_cannot_loosen_the_panel_declaration() {
        let panel = panel_tags("inspectable", "irreversible", "bounded");
        let request = vec![
            tag("d", "case-1"),
            tag(governance::TAG_TP_REVERSIBILITY, "reversible"),
            tag("risk-tier", "low"),
        ];
        let boundary = plan_request_boundary(
            "case-1",
            "agent",
            &request,
            "{}",
            Some(&panel),
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(
            boundary.props.unwrap().reversibility,
            Reversibility::Irreversible
        );
        assert_eq!(boundary.effective, RiskTier::High);
        assert_eq!(boundary.declared, Some(RiskTier::Low), "still telemetry");
    }

    /// A request may *tighten*: that is the whole point of allowing it to
    /// declare at all.
    #[test]
    fn request_tag_may_tighten_the_panel_declaration() {
        let panel = panel_tags("inspectable", "reversible", "bounded");
        let request = vec![
            tag("d", "case-1"),
            tag(governance::TAG_TP_STAKES, "critical"),
        ];
        let boundary = plan_request_boundary(
            "case-1",
            "agent",
            &request,
            "{}",
            Some(&panel),
            RiskTier::Low,
            KEY,
        );
        assert_eq!(boundary.props.unwrap().stakes, Stakes::Critical);
        assert_eq!(boundary.effective, RiskTier::High);
    }

    /// The declared tier is read from the `risk-tier` tag OR the request
    /// content, so neither publisher has to change to be understood.
    #[test]
    fn declared_tier_reads_from_tag_or_content() {
        let from_tag = plan_request_boundary(
            "c",
            "agent",
            &[tag("risk-tier", "critical")],
            "{}",
            None,
            RiskTier::Low,
            KEY,
        );
        assert_eq!(from_tag.declared, Some(RiskTier::Critical));
        assert_eq!(from_tag.effective, RiskTier::Critical);

        let from_content = plan_request_boundary(
            "c",
            "agent",
            &[],
            r#"{"fields":{},"risk_tier":"high"}"#,
            None,
            RiskTier::Low,
            KEY,
        );
        assert_eq!(from_content.declared, Some(RiskTier::High));
        assert_eq!(from_content.effective, RiskTier::High);
    }

    /// `Opaque` work floors at `Medium` and is never member-suppressed.
    #[test]
    fn opaque_work_floors_at_medium_and_is_shown() {
        let panel = panel_tags("opaque", "reversible", "bounded");
        let boundary = plan_request_boundary(
            "case-1",
            "agent",
            &[tag("risk-tier", "low")],
            "{}",
            Some(&panel),
            RiskTier::Low,
            KEY,
        );
        assert_eq!(boundary.effective, RiskTier::Medium);
        assert!(!governance::is_member_suppressed_effective(
            boundary.props.as_ref(),
            boundary.effective,
            boundary.calibration_sample
        ));
        assert_eq!(boundary.props.unwrap().verifiability, Verifiability::Opaque);
    }

    // ── Calibration sampling and probes ─────────────────────────────────

    /// Sampling only ever applies to a case the member surface would otherwise
    /// hide: marking a case that is already shown would inflate the
    /// `calibration_shown` denominator with cases nobody chose to show.
    #[test]
    fn only_suppressible_cases_are_sampled() {
        let panel = vec![
            tag("d", "p"),
            tag(governance::TAG_CALIBRATION_SAMPLE_RATE, "1.0"),
        ];
        let low = plan_request_boundary(
            "case-low",
            "agent",
            &[tag("risk-tier", "low")],
            "{}",
            Some(&panel),
            RiskTier::Low,
            KEY,
        );
        assert!(low.calibration_sample, "a low case is suppressible");

        let high = plan_request_boundary(
            "case-high",
            "agent",
            &[tag("risk-tier", "high")],
            "{}",
            Some(&panel),
            RiskTier::Low,
            KEY,
        );
        assert!(!high.calibration_sample, "a high case is already shown");
    }

    /// The evasion this closes: the `d` tag IS the case id, and the requesting
    /// agent chooses it. If sampling were an unkeyed hash of that, an agent
    /// could grind `d` tags offline against the panel's published rate until it
    /// found one that is never sampled. Keyed, the same id resolves differently
    /// under different relay keys, so there is nothing to grind towards.
    #[test]
    fn an_agent_cannot_grind_its_case_id_out_of_sampling() {
        let panel = vec![
            tag("d", "p"),
            tag(governance::TAG_CALIBRATION_SAMPLE_RATE, "0.5"),
        ];
        let sampled_under = |key: &[u8], case_id: &str| {
            plan_request_boundary(
                case_id,
                "agent",
                &[tag("risk-tier", "low")],
                "{}",
                Some(&panel),
                RiskTier::Low,
                key,
            )
            .calibration_sample
        };

        // An agent grinds offline and finds an id unsampled under the key it
        // guessed at.
        let evader = (0..10_000)
            .map(|i| format!("agent-chosen-{i}"))
            .find(|id| !sampled_under(b"guessed-key", id))
            .expect("an unsampled id exists at rate 0.5");

        // Against the relay's real key, the grinding bought nothing.
        assert!(
            (0..64u32).any(|n| sampled_under(format!("real-key-{n}").as_bytes(), &evader)),
            "an id ground against one key evaded every key: sampling is predictable"
        );
    }

    /// A calibration sample is shown rather than suppressed — the mechanism
    /// that keeps reviewers exposed to routine agent output (C5/C6).
    #[test]
    fn a_calibration_sample_is_not_suppressed() {
        let panel = vec![
            tag("d", "p"),
            tag(governance::TAG_CALIBRATION_SAMPLE_RATE, "1.0"),
        ];
        let b = plan_request_boundary(
            "case-low",
            "agent",
            &[tag("risk-tier", "low")],
            "{}",
            Some(&panel),
            RiskTier::Low,
            KEY,
        );
        assert_eq!(b.effective, RiskTier::Low);
        assert!(!governance::is_member_suppressed_effective(
            b.props.as_ref(),
            b.effective,
            b.calibration_sample
        ));
    }

    /// EXP-AC-006: a `probe` tag is honoured only from the panel's REGISTERED
    /// probe agent. From anyone else it is noise that would corrupt the catch
    /// rate, so it is dropped rather than recorded.
    #[test]
    fn probe_is_honoured_only_from_the_registered_probe_agent() {
        let prober = "a".repeat(64);
        let panel = vec![tag("d", "p"), tag(governance::TAG_PROBE_AGENT, &prober)];
        let request = vec![tag(governance::TAG_PROBE, "deadbeef")];

        let registered = plan_request_boundary(
            "c",
            &prober,
            &request,
            "{}",
            Some(&panel),
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(registered.probe_digest.as_deref(), Some("deadbeef"));

        let impostor = plan_request_boundary(
            "c",
            &"b".repeat(64),
            &request,
            "{}",
            Some(&panel),
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(impostor.probe_digest, None);

        // And a panel with no registered probe agent honours none at all.
        let unregistered = plan_request_boundary(
            "c",
            &prober,
            &request,
            "{}",
            Some(&[tag("d", "p")]),
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(unregistered.probe_digest, None);
    }

    /// The panel's ageing deadline travels onto the case so the cron is a
    /// single indexed scan, and falls back to the documented default.
    #[test]
    fn max_pending_hours_comes_from_the_panel_or_the_default() {
        let panel = vec![tag("d", "p"), tag(governance::TAG_MAX_PENDING_HOURS, "6")];
        assert_eq!(
            plan_request_boundary("c", "a", &[], "{}", Some(&panel), RiskTier::Medium, KEY,)
                .max_pending_hours,
            6
        );
        assert_eq!(
            plan_request_boundary("c", "a", &[], "{}", None, RiskTier::Medium, KEY,)
                .max_pending_hours,
            governance::DEFAULT_MAX_PENDING_HOURS
        );
    }

    // ── Delegation admission (FR6.2) ────────────────────────────────────

    #[test]
    fn admin_decides_any_case() {
        assert_eq!(
            response_admission(true, false, false),
            ResponseAdmission::Admit
        );
    }

    /// EXP-AC-006 counter-example: a reviewer deciding a case not delegated to
    /// them is refused.
    #[test]
    fn reviewer_without_a_delegation_is_refused() {
        assert_eq!(
            response_admission(false, true, false),
            ResponseAdmission::BlockedNotDelegated
        );
    }

    #[test]
    fn reviewer_with_a_delegation_is_admitted() {
        assert_eq!(
            response_admission(false, true, true),
            ResponseAdmission::Admit
        );
    }

    /// A delegation row for a non-reviewer does not make them a decider: both
    /// halves are required, so a stale row cannot promote an ordinary member.
    #[test]
    fn a_delegation_alone_does_not_admit_a_non_reviewer() {
        assert_eq!(
            response_admission(false, false, true),
            ResponseAdmission::BlockedNotAuthorised
        );
        assert_eq!(
            response_admission(false, false, false),
            ResponseAdmission::BlockedNotAuthorised
        );
    }

    // ── Human resolution of a high/critical case (invariants 4 and 8) ────

    fn case_row_at_tier(tier: &str) -> BrokerCaseRow {
        BrokerCaseRow {
            category: "manual_submission".into(),
            state: "open".into(),
            effective_tier: Some(tier.into()),
            nostr_event_id: Some("r".repeat(64)),
            created_by: "agent-alice".into(),
            from_share_state: None,
            to_share_state: None,
        }
    }

    #[test]
    fn high_and_critical_require_a_human() {
        assert!(human_resolution_required(RiskTier::High));
        assert!(human_resolution_required(RiskTier::Critical));
        assert!(!human_resolution_required(RiskTier::Medium));
        assert!(!human_resolution_required(RiskTier::Low));
    }

    #[test]
    fn resolver_defaults_to_the_human_signer() {
        assert_eq!(
            parse_resolver(r#"{"action":"approve"}"#, "human-bob"),
            Resolver::Human("human-bob".into())
        );
        assert_eq!(
            parse_resolver(
                r#"{"action":"approve","decided_by":"system:whelk-gate"}"#,
                "relay-key"
            ),
            Resolver::System("system:whelk-gate".into())
        );
    }

    /// EXP-AC-003: a case with effective `High`/`Critical` cannot reach
    /// `Decided` through any non-human path.
    #[test]
    fn a_system_actor_cannot_decide_a_high_or_critical_case() {
        for tier in ["high", "critical"] {
            let row = case_row_at_tier(tier);
            let err = plan_action_response(
                "case-1",
                Some(&row),
                &"e".repeat(64),
                r#"{"action":"approve","decided_by":"system:whelk-gate"}"#,
                "relay-key",
                None,
                2_000,
            )
            .expect_err("a system actor must not resolve a high/critical case");
            let message = format!("{err:?}");
            assert!(
                message.contains("requires a human 31403"),
                "unexpected refusal: {message}"
            );
        }
    }

    #[test]
    fn a_human_decides_a_high_case_normally() {
        let row = case_row_at_tier("high");
        let proj = plan_action_response(
            "case-1",
            Some(&row),
            &"e".repeat(64),
            r#"{"action":"approve","reasoning":"checked the diff line by line"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("a human resolves a high case");
        assert_eq!(proj.outcome, "approve");
    }

    /// A system actor may still resolve a case the boundary does not reserve —
    /// the guard is about the tier, not about disliking automation.
    #[test]
    fn a_system_actor_may_decide_a_medium_case() {
        let row = case_row_at_tier("medium");
        assert!(plan_action_response(
            "case-1",
            Some(&row),
            &"e".repeat(64),
            r#"{"action":"approve","decided_by":"system:whelk-gate"}"#,
            "relay-key",
            None,
            2_000,
        )
        .is_ok());
    }

    /// A case projected before migration 0006 has no effective tier. It keeps
    /// its prior behaviour rather than being retro-gated on a tier nobody
    /// computed.
    #[test]
    fn a_legacy_case_without_an_effective_tier_is_unaffected() {
        let row = open_legacy_case_row();
        assert!(plan_action_response(
            "case-1",
            Some(&row),
            &"e".repeat(64),
            r#"{"action":"approve","decided_by":"system:whelk-gate"}"#,
            "relay-key",
            None,
            2_000,
        )
        .is_ok());
    }

    fn open_legacy_case_row() -> BrokerCaseRow {
        BrokerCaseRow {
            category: "manual_submission".into(),
            state: "open".into(),
            effective_tier: None,
            nostr_event_id: Some("r".repeat(64)),
            created_by: "agent-alice".into(),
            from_share_state: None,
            to_share_state: None,
        }
    }
}

#[cfg(test)]
mod ontology_governance_boundary_tests {
    //! ADR-2013: the `ontology-governance` profile's share of the boundary —
    //! the `level` tag's tier floor and the proposal expiry the relay copies
    //! onto the case. Pure seams, no live D1, as `augmentation_boundary_tests`.
    use super::*;
    use nostr_bbs_core::governance::broker::CaseState;
    use nostr_bbs_core::governance::Stakes;
    use nostr_bbs_core::ontology_governance::{self as og, ProposalLevel};

    const KEY: &[u8] = b"relay-selection-secret";

    fn tag(name: &str, value: &str) -> Vec<String> {
        vec![name.to_string(), value.to_string()]
    }

    /// The panel an operator actually publishes, rendered to the tags a 31400
    /// carries. Tests run against the real thing so a change to the panel's
    /// declaration is caught here rather than in production.
    fn ontology_panel_tags() -> Vec<Vec<String>> {
        let panel = og::ontology_governance_panel();
        let mut tags = vec![tag("d", og::PANEL_ONTOLOGY_GOVERNANCE)];
        tags.extend(panel.task_properties.unwrap().to_tags());
        tags.extend(panel.policy().to_tags());
        tags
    }

    fn proposal(level: &str, stale_after: &str) -> (Vec<Vec<String>>, String) {
        let tags = vec![
            tag("d", "case-onto-1"),
            tag(og::TAG_CONTEXT_URL, "urn:ngm:class:knowledge-graph"),
            tag(og::TAG_LEVEL, level),
            tag("risk-tier", "low"),
        ];
        let content = format!(
            r#"{{"level":"{level}","iri":"urn:ngm:class:knowledge-graph",
                 "page":"Knowledge Graph","hypothesis":"h","diff":"d",
                 "digest":"sha256:abc","blockers":[],
                 "proposer":"process:vault/1.0","generation":"visionGraph@deadbee",
                 "stale_after":"{stale_after}"}}"#
        );
        (tags, content)
    }

    fn boundary_for(level: &str, stale_after: &str) -> RequestBoundary {
        let (tags, content) = proposal(level, stale_after);
        plan_request_boundary(
            "case-onto-1",
            "agent",
            &tags,
            &content,
            Some(&ontology_panel_tags()),
            RiskTier::Medium,
            KEY,
        )
    }

    // ── The `level` tier floor (PRD §2 Q7) ──────────────────────────────

    /// The headline rule: a schema-level proposal is `High` even though the
    /// proposing agent declared `low` and the panel declares only
    /// `significant` stakes.
    #[test]
    fn a_schema_proposal_is_floored_at_high() {
        let boundary = boundary_for("schema", "2026-10-06T00:00:00Z");
        assert_eq!(boundary.effective, RiskTier::High);
        assert_eq!(boundary.props.unwrap().stakes, Stakes::Critical);
        assert_eq!(
            boundary.declared,
            Some(RiskTier::Low),
            "the agent's own claim survives as telemetry, not as the boundary"
        );
    }

    /// A demotion reaches as far as a schema change, so it is tiered the same.
    #[test]
    fn a_demotion_proposal_is_floored_at_high() {
        assert_eq!(
            boundary_for("demotion", "2026-10-06T00:00:00Z").effective,
            RiskTier::High
        );
    }

    /// The falsification target: if every ontology case were `High`, the rule
    /// above would be testing nothing. A content proposal is not floored.
    #[test]
    fn a_content_proposal_is_not_floored_at_high() {
        let boundary = boundary_for("content", "2026-10-06T00:00:00Z");
        assert_ne!(boundary.effective, RiskTier::High);
        assert_eq!(boundary.props.unwrap().stakes, Stakes::Significant);
    }

    /// A non-ontology 31402 on some other panel is untouched by this profile.
    #[test]
    fn a_request_without_a_level_tag_gains_no_floor_and_no_expiry() {
        let boundary = plan_request_boundary(
            "case-1",
            "agent",
            &[tag("d", "case-1")],
            r#"{"stale_after":"2020-01-01T00:00:00Z"}"#,
            None,
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(boundary.effective, RiskTier::Medium);
        assert_eq!(
            boundary.stale_after, None,
            "a `stale_after` on a request that is not an ontology proposal is \
             not this relay's business to honour"
        );
    }

    // ── Expiry carried onto the case ────────────────────────────────────

    #[test]
    fn the_proposal_expiry_is_copied_onto_the_case() {
        let boundary = boundary_for("content", "2026-10-06T00:00:00Z");
        assert_eq!(boundary.stale_after, Some(1_791_244_800));
        assert!(og::is_expired(1_791_244_800, 1_791_244_801));
        assert!(!og::is_expired(1_791_244_800, 1_791_244_800));
    }

    #[test]
    fn an_unreadable_expiry_leaves_the_case_out_of_the_sweep() {
        let (tags, _) = proposal("content", "");
        let boundary = plan_request_boundary(
            "case-onto-1",
            "agent",
            &tags,
            r#"{"level":"content","stale_after":"whenever"}"#,
            Some(&ontology_panel_tags()),
            RiskTier::Medium,
            KEY,
        );
        assert_eq!(boundary.stale_after, None);
        // …but the case is still tiered and still ages, so it is not lost.
        assert_eq!(boundary.max_pending_hours, og::STALE_AFTER_DEFAULT_HOURS);
    }

    // ── Promote / Demote parsing off the signed 31403 ───────────────────

    /// A schema-level ontology case as the relay projected it: `high`, because
    /// that is what [`a_schema_proposal_is_floored_at_high`] proves it becomes.
    fn schema_case_row() -> BrokerCaseRow {
        BrokerCaseRow {
            category: "knowledge_enrichment".into(),
            state: "open".into(),
            effective_tier: Some(RiskTier::High.as_str().to_string()),
            nostr_event_id: Some("r".repeat(64)),
            created_by: "agent-vault".into(),
            from_share_state: None,
            to_share_state: None,
        }
    }

    #[test]
    fn promote_and_demote_project_with_the_iri_they_signed() {
        let row = schema_case_row();
        let promote = plan_action_response(
            "case-onto-1",
            Some(&row),
            &"a".repeat(64),
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("promote projects");
        assert_eq!(promote.outcome, "promote");
        assert_eq!(
            promote.outcome_detail.as_deref(),
            Some("urn:ngm:class:knowledge-graph")
        );
        assert_eq!(promote.new_state, CaseState::Promoted);

        let demote = plan_action_response(
            "case-onto-1",
            Some(&schema_case_row()),
            &"b".repeat(64),
            r#"{"action":"demote","iri":"urn:ngm:class:knowledge-graph"}"#,
            "human-bob",
            None,
            2_000,
        )
        .expect("demote projects");
        assert_eq!(demote.outcome, "demote");
        assert_eq!(
            demote.outcome_detail.as_deref(),
            Some("urn:ngm:class:knowledge-graph")
        );
        // A demotion is a resolved decision; it gets no state of its own.
        assert_eq!(demote.new_state, CaseState::Decided);
    }

    /// A promote or demote settles an ontology case exactly as approve does:
    /// the projected state is terminal, so the cron sweeps and the projection
    /// guard (`state IN ('open', 'under_review', 'reopened')`) leave it alone,
    /// and a second response on it is refused.
    #[test]
    fn promote_and_demote_settle_the_case_like_approve() {
        for (content, persisted) in [
            (r#"{"action":"approve"}"#, "decided"),
            (
                r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
                "promoted",
            ),
            (
                r#"{"action":"demote","iri":"urn:ngm:class:knowledge-graph"}"#,
                "decided",
            ),
        ] {
            let proj = plan_action_response(
                "case-onto-1",
                Some(&schema_case_row()),
                &"e".repeat(64),
                content,
                "human-bob",
                None,
                2_000,
            )
            .expect("a human decision projects");
            assert!(proj.new_state.is_terminal(), "{content} settles the case");
            assert_eq!(proj.new_state.as_str(), persisted);
            assert!(!matches!(persisted, "open" | "under_review" | "reopened"));

            let mut settled = schema_case_row();
            settled.state = persisted.into();
            assert!(
                matches!(
                    plan_action_response(
                        "case-onto-1",
                        Some(&settled),
                        &"f".repeat(64),
                        r#"{"action":"approve"}"#,
                        "human-bob",
                        Some(proj.decision_id.clone()),
                        2_001,
                    ),
                    Err(governance::broker::OrchestrationError::Case(
                        governance::broker::CaseError::AlreadyTerminal(_)
                    ))
                ),
                "a {persisted} case refuses a second response"
            );
        }
    }

    /// A `promote`/`demote` with no `iri` is refused rather than parked: the
    /// apply path has nothing to act on, and inventing a subject for it is the
    /// one mistake that writes to the wrong page.
    #[test]
    fn a_subjectless_promote_or_demote_is_refused() {
        for content in [r#"{"action":"promote"}"#, r#"{"action":"demote"}"#] {
            assert!(
                nostr_bbs_core::governance::broker::DecisionOutcome::from_response_content(content)
                    .is_none(),
                "{content} must not parse"
            );
        }
    }

    /// The point of flooring a schema proposal at `High`: the corpus write is
    /// then reserved for a person. A reasoner stamping `system:whelk-gate`
    /// cannot promote a page, however well its gate ran.
    #[test]
    fn a_reasoner_may_not_promote_a_schema_level_page() {
        let refused = plan_action_response(
            "case-onto-1",
            Some(&schema_case_row()),
            &"c".repeat(64),
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph",
                "decided_by":"system:whelk-gate"}"#,
            "agent-vault",
            None,
            2_000,
        );
        assert!(
            refused.is_err(),
            "a system resolver must not close a High case"
        );

        // The same body from a human signer, with no `decided_by`, projects.
        assert!(plan_action_response(
            "case-onto-1",
            Some(&schema_case_row()),
            &"d".repeat(64),
            r#"{"action":"promote","iri":"urn:ngm:class:knowledge-graph"}"#,
            "human-bob",
            None,
            2_000,
        )
        .is_ok());
    }

    #[test]
    fn the_level_a_proposal_declares_round_trips() {
        for (s, level) in [
            ("content", ProposalLevel::Content),
            ("schema", ProposalLevel::Schema),
            ("demotion", ProposalLevel::Demotion),
        ] {
            assert_eq!(ProposalLevel::parse(s), level);
            assert_eq!(level.as_str(), s);
        }
    }
}

#[cfg(test)]
mod req_gate_ordering_tests {
    //! The auth-bypass deepsec-gate found in `handle_req`: the subscription was
    //! stored before the read gates ran, and what was stored was the client's
    //! RAW filter while the gated one was a shadowed local used only for the
    //! immediate `query_events`. A refused subscription therefore stayed in
    //! `session.subscriptions`, and `broadcast_event` matched every later event
    //! against the un-gated filter — the historical read was refused and the
    //! live stream was delivered anyway.
    //!
    //! `handle_req` needs a live WebSocket and Durable Object, so the ordering
    //! itself cannot be driven from a unit test. What is pinned here is the
    //! property that makes the ordering matter: the gated filter is not the same
    //! object as the raw one, so storing the wrong one is a real difference and
    //! not a distinction without one.
    use super::*;

    fn dm_filter() -> Vec<NostrFilter> {
        vec![serde_json::from_value(serde_json::json!({ "kinds": [1059] })).expect("valid filter")]
    }

    /// An unauthenticated session cannot subscribe to sealed DMs at all, so
    /// there is nothing legitimate to store.
    #[test]
    fn an_unauthenticated_sealed_dm_subscription_yields_no_filter_to_store() {
        assert!(NostrRelayDO::gate_kind_1059_filters(dm_filter(), &None).is_none());
    }

    /// An authenticated session's stored filter must be the REWRITTEN one: it
    /// carries a `#p` binding the client never sent. Storing the raw filter
    /// would leave the subscription unbound to any recipient, which is exactly
    /// what the live broadcast path then honoured.
    #[test]
    fn the_gated_filter_differs_from_the_raw_one_and_binds_the_recipient() {
        let pk = "a".repeat(64);
        let raw = dm_filter();
        assert!(
            !raw[0].extra.contains_key("#p"),
            "the client sent no recipient binding"
        );

        let gated = NostrRelayDO::gate_kind_1059_filters(raw.clone(), &Some(pk.clone()))
            .expect("an authed session may read its own sealed DMs");
        assert_eq!(
            gated[0].extra.get("#p"),
            Some(&serde_json::json!([pk])),
            "the stored filter must bind to the authed recipient"
        );
        assert_ne!(
            gated[0].extra.get("#p"),
            raw[0].extra.get("#p"),
            "raw and gated must not be interchangeable"
        );
    }
}

#[cfg(test)]
mod rationale_gate_tests {
    //! FR2.2 relay-side: a 31403 on an effective high/critical case must carry
    //! a human rationale of at least 20 Unicode scalars, refused before
    //! `save_event` with the token `rationale_required`.
    //!
    //! The auditor's counter-example (client evidence `53ca2e2`) was that the
    //! relay accepted `reasoning: "x"` and accepted no reasoning at all, which
    //! made FR2.2 a forum-UI convention rather than a protocol rule — and a
    //! 31403 is a signed event any script can publish straight at the relay.
    //!
    //! `handle_event` needs a live WebSocket and D1, so these exercise the two
    //! pure seams the gate is built from: the content parse, and
    //! `governance::check_rationale`. The env-bound half is one `SELECT` of
    //! `broker_cases.effective_tier`.
    use super::*;
    use nostr_bbs_core::governance::{check_rationale, RationaleError};

    fn approve(reasoning: &str) -> String {
        serde_json::json!({ "action": "approve", "reasoning": reasoning }).to_string()
    }

    // ── The content parse ───────────────────────────────────────────────

    #[test]
    fn the_action_and_reasoning_are_read_off_the_signed_content() {
        let (action, reasoning) = response_action_and_reasoning(&approve("checked the diff"));
        assert_eq!(action.as_deref(), Some("approve"));
        assert_eq!(reasoning.as_deref(), Some("checked the diff"));
    }

    #[test]
    fn an_absent_reasoning_field_reads_as_absent() {
        let (action, reasoning) = response_action_and_reasoning(r#"{"action":"approve"}"#);
        assert_eq!(action.as_deref(), Some("approve"));
        assert_eq!(reasoning, None, "absence must not become an empty string");
    }

    /// A body that does not parse is not refused *for want of a rationale* —
    /// it is rejected further down for being malformed. Refusing it here would
    /// tell the publisher something untrue about why.
    #[test]
    fn a_malformed_body_yields_no_action_and_so_no_rationale_refusal() {
        let (action, _) = response_action_and_reasoning("not json at all");
        assert_eq!(action, None);
    }

    // ── The rule, over the parsed content ───────────────────────────────

    /// The auditor's two fixtures, by name: `reasoning: "x"` and no reasoning.
    #[test]
    fn the_auditor_counter_examples_are_now_refused() {
        for content in [approve("x"), r#"{"action":"approve"}"#.to_string()] {
            let (action, reasoning) = response_action_and_reasoning(&content);
            let err = check_rationale(
                RiskTier::Critical,
                action.as_deref().unwrap(),
                reasoning.as_deref(),
            )
            .expect_err("a critical case must not accept this");
            assert_eq!(err.reason(), "rationale_required");
        }
    }

    /// 19 scalars padded with spaces is 19 scalars.
    #[test]
    fn nineteen_characters_with_padding_is_refused() {
        let content = approve("                   abcdefghijklmnopqrs   ");
        let (action, reasoning) = response_action_and_reasoning(&content);
        assert_eq!(
            check_rationale(
                RiskTier::High,
                action.as_deref().unwrap(),
                reasoning.as_deref()
            ),
            Err(RationaleError::TooShort { chars: 19 })
        );
    }

    /// 20 astral scalars (80 bytes) is 20 characters and is accepted — the
    /// test fails if anyone counts bytes.
    #[test]
    fn twenty_astral_characters_are_accepted_through_the_json_round_trip() {
        let rationale = "\u{1D11E}".repeat(20);
        let content = approve(&rationale);
        let (action, reasoning) = response_action_and_reasoning(&content);
        assert_eq!(reasoning.as_ref().unwrap().chars().count(), 20);
        assert_eq!(reasoning.as_ref().unwrap().len(), 80);
        assert_eq!(
            check_rationale(
                RiskTier::High,
                action.as_deref().unwrap(),
                reasoning.as_deref()
            ),
            Ok(())
        );
    }

    /// Low and medium tiers are untouched: the gate is about consequence.
    #[test]
    fn a_low_tier_case_still_accepts_a_bare_decision() {
        let (action, reasoning) = response_action_and_reasoning(r#"{"action":"approve"}"#);
        for tier in [RiskTier::Low, RiskTier::Medium] {
            assert_eq!(
                check_rationale(tier, action.as_deref().unwrap(), reasoning.as_deref()),
                Ok(())
            );
        }
    }

    #[test]
    fn delegate_on_a_critical_case_without_a_rationale_is_refused() {
        let content =
            serde_json::json!({ "action": "delegate", "delegate_to": "human-carol" }).to_string();
        let (action, reasoning) = response_action_and_reasoning(&content);
        assert_eq!(action.as_deref(), Some("delegate"));
        assert_eq!(
            check_rationale(
                RiskTier::Critical,
                action.as_deref().unwrap(),
                reasoning.as_deref()
            ),
            Err(RationaleError::Missing)
        );
    }

    /// A case projected before migration 0006 has no effective tier, so the
    /// gate does not run at all — legacy behaviour, unchanged.
    #[test]
    fn a_legacy_untiered_case_is_not_gated() {
        // `case_effective_tier` returns None for such a case, and the gate is
        // inside `if let Some(effective)`. The parse still works, and nothing
        // downstream refuses it.
        let (action, reasoning) = response_action_and_reasoning(r#"{"action":"approve"}"#);
        assert_eq!(action.as_deref(), Some("approve"));
        assert_eq!(reasoning, None);
    }
}

#[cfg(test)]
mod sealed_original_tests {
    //! ADR-2017: the drift exemption and the write rule for sealed originals.
    //! The handler feeds these pure decisions from `validate_event` and from
    //! the kind-42 channel/zone gate; the D1 lookups behind `is_admin` and the
    //! channel's zone are exercised elsewhere.
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const OLD: u64 = NOW - 400 * 24 * 60 * 60;

    fn event(kind: u64, created_at: u64, tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: "1".repeat(64),
            pubkey: "2".repeat(64),
            created_at,
            kind,
            tags,
            content: String::new(),
            sig: "3".repeat(128),
        }
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    fn envelope_tags(sealed: Vec<String>) -> Vec<Vec<String>> {
        let chan = "c".repeat(64);
        vec![
            tag(&["e", &chan, "", "root"]),
            tag(&["zk", "zone3", "1", &"d".repeat(64)]),
            sealed,
        ]
    }

    fn well_formed() -> Vec<String> {
        tag(&["sealed", &"a".repeat(64), "1"])
    }

    #[test]
    fn reject_strings_match_adr_2017_verbatim() {
        assert_eq!(
            SEALED_ADMIN_ONLY,
            "blocked: sealed originals are admin-only"
        );
        assert_eq!(
            SEALED_ENCRYPTED_ZONES_ONLY,
            "blocked: sealed originals belong to encrypted zones"
        );
    }

    #[test]
    fn well_formed_sealed_kind_42_is_drift_exempt() {
        let ev = event(42, OLD, envelope_tags(well_formed()));
        assert!(sealed_drift_exempt(&ev));
        assert!(timestamp_drift_ok(&ev, NOW));
    }

    #[test]
    fn exemption_is_kind_42_only() {
        for kind in [1, 7, 40, 41, 1059] {
            let ev = event(kind, OLD, envelope_tags(well_formed()));
            assert!(!sealed_drift_exempt(&ev), "kind {kind}");
            assert!(!timestamp_drift_ok(&ev, NOW), "kind {kind}");
        }
    }

    #[test]
    fn malformed_marker_buys_no_exemption() {
        for bad in [
            tag(&["sealed"]),
            tag(&["sealed", &"a".repeat(64)]),
            tag(&["sealed", "not-hex", "1"]),
            tag(&["sealed", &"a".repeat(63), "1"]),
            tag(&["sealed", &"a".repeat(64), "v1"]),
        ] {
            let ev = event(42, OLD, envelope_tags(bad.clone()));
            assert!(!sealed_drift_exempt(&ev), "{bad:?}");
            assert!(!timestamp_drift_ok(&ev, NOW), "{bad:?}");
            // ...but the write gate still sees it and refuses a non-admin.
            assert!(nostr_bbs_sealed_original::has_sealed_tag(&ev.tags));
            assert_eq!(
                sealed_write_rejection(true, false, Some(true)),
                Some(SEALED_ADMIN_ONLY)
            );
        }
    }

    #[test]
    fn plain_kind_42_keeps_the_drift_check() {
        let chan = "c".repeat(64);
        let tags = vec![tag(&["e", &chan, "", "root"])];
        assert!(!timestamp_drift_ok(&event(42, OLD, tags.clone()), NOW));
        assert!(timestamp_drift_ok(&event(42, NOW - 60, tags.clone()), NOW));
        assert!(timestamp_drift_ok(
            &event(42, NOW - MAX_TIMESTAMP_DRIFT, tags.clone()),
            NOW
        ));
        assert!(!timestamp_drift_ok(
            &event(42, NOW - MAX_TIMESTAMP_DRIFT - 1, tags),
            NOW
        ));
    }

    #[test]
    fn sealed_envelope_is_not_exempt_into_the_future() {
        let tags = envelope_tags(well_formed());
        assert!(timestamp_drift_ok(
            &event(42, NOW + MAX_TIMESTAMP_DRIFT, tags.clone()),
            NOW
        ));
        assert!(!timestamp_drift_ok(
            &event(42, NOW + MAX_TIMESTAMP_DRIFT + 1, tags),
            NOW
        ));
    }

    #[test]
    fn unsealed_events_fall_through_to_the_zone_gate() {
        for is_admin in [false, true] {
            for zone in [None, Some(false), Some(true)] {
                assert_eq!(sealed_write_rejection(false, is_admin, zone), None);
            }
        }
    }

    #[test]
    fn sealed_from_non_admin_is_refused_everywhere() {
        for zone in [None, Some(false), Some(true)] {
            assert_eq!(
                sealed_write_rejection(true, false, zone),
                Some(SEALED_ADMIN_ONLY)
            );
        }
    }

    #[test]
    fn sealed_from_admin_needs_an_encrypted_zone() {
        // Unscoped channel: members may post there, so the envelope must be
        // refused even though the author is an admin.
        assert_eq!(
            sealed_write_rejection(true, true, None),
            Some(SEALED_ENCRYPTED_ZONES_ONLY)
        );
        assert_eq!(
            sealed_write_rejection(true, true, Some(false)),
            Some(SEALED_ENCRYPTED_ZONES_ONLY)
        );
        assert_eq!(sealed_write_rejection(true, true, Some(true)), None);
    }

    #[test]
    fn real_envelope_passes_the_ciphertext_rule() {
        use nostr_bbs_core::keys::SecretKey;
        use nostr_bbs_core::{sign_event, UnsignedEvent};
        use nostr_bbs_sealed_original::seal_original;

        let author = SecretKey::from_bytes([0x11; 32]).unwrap();
        let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
        let zone = SecretKey::from_bytes([0x33; 32]).unwrap();
        let chan = "c".repeat(64);
        let signing_key = nostr_bbs_core::keys::signing_key_from_bytes(author.as_bytes()).unwrap();
        let original = sign_event(
            UnsignedEvent {
                pubkey: author.public_key().to_hex(),
                created_at: OLD,
                kind: 42,
                tags: vec![tag(&["e", &chan, "", "root"])],
                content: "from before encryption".into(),
            },
            &signing_key,
        )
        .unwrap();
        let env = seal_original(
            &original,
            "zone3",
            1,
            &zone.public_key().to_hex(),
            &migrator,
        )
        .unwrap();

        assert!(timestamp_drift_ok(&env, NOW));
        assert_eq!(sealed_write_rejection(true, true, Some(true)), None);
        assert!(crate::zone_config::is_zone_ciphertext(
            "zone3",
            &env.tags,
            &env.content
        ));
        // The gate keys on the channel `e` tag, which is the envelope's first.
        assert_eq!(filter::tag_value(&env, "e").as_deref(), Some(chan.as_str()));
    }
}

#[cfg(test)]
mod zone_read_rule_tests {
    //! ADR-2018: the D1-free zone read rule must match `trust::has_zone_access`
    //! (public read, or whitelist admin, or a required cohort; unknown denies).
    use super::{zone_read_permitted, ViewerContext};
    use crate::zone_config::ZoneConfig;

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(
            r#"[{"id":"public","required_cohorts":[],"visibility":"public"},
                {"id":"zone2","required_cohorts":["friends"],"visibility":"locked"}]"#,
        )
    }

    /// An event refused for want of an admin can be tried again when nobody could
    /// say whether its author is one; any other refusal stays what it is.
    #[test]
    fn an_admin_flag_that_cannot_be_read_is_no_refusal_for_good() {
        use crate::relay_do::nip_handlers::*;
        let wants_an_admin = [
            "blocked: admin-only group action",
            SEALED_ADMIN_ONLY,
            ResponseAdmission::BlockedNotAuthorised.reason(),
            ResponseAdmission::BlockedNotDelegated.reason(),
        ];
        for reason in wants_an_admin {
            for known in [true, false] {
                assert_eq!(not_an_admin(Ok(known), reason), reason);
            }
            let said = not_an_admin(Err(LookupFailed), reason);
            assert_eq!(said, nip42::LOOKUP_FAILED_REASON, "{reason}");
        }
        let other = "invalid: missing group tag";
        assert_eq!(not_an_admin(Err(LookupFailed), other), other);
    }

    fn ctx(cohorts: &[&str], admin: bool) -> ViewerContext {
        ViewerContext {
            session_pubkey: Some("s".into()),
            access_pubkey: Some("s".into()),
            is_admin: false,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: admin,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    #[test]
    fn public_zone_is_readable_by_anyone_including_unauthenticated() {
        let anon = ViewerContext {
            session_pubkey: None,
            access_pubkey: None,
            is_admin: false,
            viewer_cohorts: vec![],
            viewer_is_admin: false,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        };
        assert!(zone_read_permitted(&zones(), "public", &anon));
        assert!(zone_read_permitted(&zones(), "public", &ctx(&[], false)));
    }

    #[test]
    fn locked_zone_needs_a_required_cohort_or_the_whitelist_admin_flag() {
        assert!(!zone_read_permitted(&zones(), "zone2", &ctx(&[], false)));
        assert!(!zone_read_permitted(
            &zones(),
            "zone2",
            &ctx(&["family"], false)
        ));
        assert!(zone_read_permitted(
            &zones(),
            "zone2",
            &ctx(&["friends"], false)
        ));
        assert!(zone_read_permitted(&zones(), "zone2", &ctx(&[], true)));
    }

    #[test]
    fn unknown_zone_denies_even_with_cohorts() {
        assert!(!zone_read_permitted(
            &zones(),
            "zone9",
            &ctx(&["friends"], false)
        ));
        assert!(
            zone_read_permitted(&zones(), "zone9", &ctx(&[], true)),
            "admins bypass"
        );
    }
}

#[cfg(test)]
mod recipient_key_read_tests {
    //! Phase 2: reads and deletion with registered inbox keys. The chain below
    //! composes the same predicates the REQ/COUNT/broadcast paths run, in order:
    //! the `#p` rewrite, `gift_wrap_readable_by_any`, then the protected-kind gate.
    use super::*;
    use crate::recipient_keys::{read_set, wrap_addressed_to};

    const OWNER: &str = "aa";
    const INBOX: &str = "bb";
    const OTHER: &str = "cc";

    fn wrap_to(recipient: &str) -> NostrEvent {
        serde_json::from_value(serde_json::json!({
            "id": "0".repeat(64), "pubkey": "e".repeat(64), "created_at": 1, "kind": 1059,
            "tags": [["p", recipient]], "content": "x", "sig": "0".repeat(128)
        }))
        .expect("valid event")
    }

    fn req(v: serde_json::Value) -> Vec<NostrFilter> {
        vec![serde_json::from_value(v).expect("filter")]
    }

    /// Would `session` (with inbox keys `keys`) be shown `event` by a REQ asking `filter`?
    fn delivered(
        session: &str,
        keys: &[&str],
        filter: serde_json::Value,
        event: &NostrEvent,
    ) -> bool {
        let extra: Vec<String> = keys.iter().map(|k| k.to_string()).collect();
        let set = read_set(session, &extra);
        let f = NostrRelayDO::gate_kind_1059_filters_with(
            req(filter),
            &Some(session.to_string()),
            Some(&set),
        )
        .expect("authed");
        // The stored filter is the client's own; an absent `#p` constrains nothing.
        let sql_matches = match f[0].extra.get("#p").and_then(|v| v.as_array()) {
            None => true,
            Some(p) => event
                .tags
                .iter()
                .any(|t| t[0] == "p" && p.iter().any(|v| v.as_str() == Some(t[1].as_str()))),
        };
        let recipients: Vec<String> = event.tags.iter().map(|t| t[1].clone()).collect();
        sql_matches
            && gift_wrap_readable_by_any(event, &set)
            && nip42::protected_read_permitted_with_keys(
                event.kind,
                &event.pubkey,
                &recipients,
                Some(session),
                &extra,
                AuthMode::Nip42,
            )
    }

    /// ADR-2028 decision 8: the viewer's set is its pubkey plus the epoch keys
    /// `epoch_keys_for_viewer` derives from its cohorts, so a cohort member is
    /// served the zone's wrap without authenticating as the epoch key.
    #[test]
    fn epoch_wrap_is_served_to_a_cohort_member_and_withheld_from_others() {
        let zones = ZoneConfig::from_json(
            r#"[{"id":"family","required_cohorts":["family"],"visibility":"locked"}]"#,
        );
        let rows = vec![("ee".to_string(), "family".to_string())];
        let ev = wrap_to("ee");
        let f = serde_json::json!({ "kinds": [1059], "#p": ["ee"] });
        let cohort = vec!["family".to_string()];
        let member_keys =
            crate::zone_groups::epoch_keys_for_viewer(&rows, &zones, true, &cohort, false);
        let stranger_keys =
            crate::zone_groups::epoch_keys_for_viewer(&rows, &zones, true, &[], false);
        let member: Vec<&str> = member_keys.iter().map(String::as_str).collect();
        let stranger: Vec<&str> = stranger_keys.iter().map(String::as_str).collect();
        assert!(delivered(OWNER, &member, f.clone(), &ev));
        assert!(!delivered(OTHER, &stranger, f, &ev));
    }

    #[test]
    fn epoch_keys_never_enter_the_deletion_set() {
        // Deletion uses `recipient_read_set`, which never adds epoch keys; the
        // ownership predicate it feeds therefore refuses an epoch wrap.
        let own = read_set(OWNER, &[]);
        assert!(!wrap_addressed_to(1059, r#"[["p","ee"]]"#, &own));
    }

    #[test]
    fn req_with_p_inbox_key_returns_to_the_owner_only() {
        let ev = wrap_to(INBOX);
        let f = serde_json::json!({ "kinds": [1059], "#p": [INBOX] });
        assert!(delivered(OWNER, &[INBOX], f.clone(), &ev));
        assert!(
            !delivered(OTHER, &[], f, &ev),
            "another session sees nothing"
        );
    }

    #[test]
    fn req_without_p_defaults_to_the_whole_set() {
        let f = serde_json::json!({ "kinds": [1059] });
        assert!(delivered(OWNER, &[INBOX], f.clone(), &wrap_to(INBOX)));
        assert!(delivered(OWNER, &[INBOX], f, &wrap_to(OWNER)));
    }

    #[test]
    fn count_gate_is_the_same_chain() {
        // COUNT shares gate_kind_1059_filters_with and the per-event predicates.
        let f = serde_json::json!({ "kinds": [1059], "#p": [INBOX, OTHER] });
        assert!(delivered(OWNER, &[INBOX], f.clone(), &wrap_to(INBOX)));
        assert!(!delivered(OWNER, &[INBOX], f, &wrap_to(OTHER)));
    }

    #[test]
    fn no_p_is_bound_to_set_a_and_a_sent_p_is_kept() {
        let set = read_set(OWNER, &[INBOX.into()]);
        let out = NostrRelayDO::gate_kind_1059_filters_with(
            req(serde_json::json!({ "kinds": [1059] })),
            &Some(OWNER.into()),
            Some(&set),
        )
        .unwrap();
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!(set)));
        let out = NostrRelayDO::gate_kind_1059_filters_with(
            req(serde_json::json!({ "kinds": [1059], "#p": [INBOX] })),
            &Some(OWNER.into()),
            Some(&set),
        )
        .unwrap();
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!([INBOX])));
    }

    #[test]
    fn foreign_p_is_stored_as_sent_and_the_event_check_withholds() {
        let out = NostrRelayDO::gate_kind_1059_filters_with(
            req(serde_json::json!({ "kinds": [1059], "#p": [OTHER] })),
            &Some(OWNER.into()),
            Some(&read_set(OWNER, &[INBOX.into()])),
        )
        .unwrap();
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!([OTHER])));
        assert!(!delivered(
            OWNER,
            &[INBOX],
            serde_json::json!({ "kinds": [1059], "#p": [OTHER] }),
            &wrap_to(OTHER)
        ));
    }

    #[test]
    fn inbox_req_after_an_empty_cached_key_list_is_stored_intact_and_delivers_once_refreshed() {
        // Identity REQ ran first and saw no keys; registration lands afterwards.
        let f = serde_json::json!({ "kinds": [1059], "#p": [INBOX] });
        let stored = NostrRelayDO::gate_kind_1059_filters_with(
            req(f.clone()),
            &Some(OWNER.into()),
            Some(&read_set(OWNER, &[])),
        )
        .unwrap();
        assert_eq!(stored[0].extra.get("#p"), Some(&serde_json::json!([INBOX])));
        let ev = wrap_to(INBOX);
        assert!(!delivered(OWNER, &[], f.clone(), &ev), "list still empty");
        assert!(delivered(OWNER, &[INBOX], f, &ev), "list refreshed");
    }

    #[test]
    fn a_second_p_does_not_make_a_wrap_readable_by_its_holder() {
        let mut ev = wrap_to(OTHER);
        ev.tags.push(vec!["p".into(), INBOX.into()]);
        assert!(!gift_wrap_readable_by_any(
            &ev,
            &read_set(OWNER, &[INBOX.into()])
        ));
    }

    #[test]
    fn feature_off_keeps_the_overwrite_and_the_single_key_rule() {
        let out = NostrRelayDO::gate_kind_1059_filters(
            req(serde_json::json!({ "kinds": [1059], "#p": [OTHER] })),
            &Some(OWNER.into()),
        )
        .unwrap();
        assert_eq!(out[0].extra.get("#p"), Some(&serde_json::json!([OWNER])));
        assert!(!nip42::protected_read_permitted(
            1059,
            &"e".repeat(64),
            &[INBOX.to_string()],
            Some(OWNER),
            AuthMode::Nip42
        ));
    }

    #[test]
    fn inbox_keys_open_only_kind_1059_in_the_protected_gate() {
        let keys = [INBOX.to_string()];
        assert!(!nip42::protected_read_permitted_with_keys(
            14,
            "e",
            &[INBOX.to_string()],
            Some(OWNER),
            &keys,
            AuthMode::Nip42
        ));
    }

    // ── deletion lane ──────────────────────────────────────────────────────

    #[test]
    fn member_deletes_a_wrap_to_their_inbox_key_but_not_to_another_member() {
        use rusqlite::{params, Connection};
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
        for (id, p) in [("w1", INBOX), ("w2", OTHER)] {
            c.execute(
                "INSERT INTO events (id,pubkey,created_at,kind,tags,content,sig) VALUES (?1,'eph',1,1059,?2,'x','s')",
                params![id, serde_json::json!([["p", p]]).to_string()],
            )
            .unwrap();
        }
        let set = read_set(OWNER, &[INBOX.into()]);
        let mut deleted = vec![];
        for id in ["w1", "w2"] {
            let (kind, tags): (i64, String) = c
                .query_row(
                    "SELECT kind, tags FROM events WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            // member_deletion_refusal: a foreign wrap is the signer's iff addressed to the signer's set.
            if wrap_addressed_to(kind as u64, &tags, &set) {
                c.execute(
                    "DELETE FROM events WHERE id = ?1 AND kind = 1059",
                    params![id],
                )
                .unwrap();
                deleted.push(id);
            }
        }
        assert_eq!(deleted, vec!["w1"]);
        let left: i64 = c
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1, "the wrap to another member survives");
    }
}

#[cfg(test)]
mod subscription_cap_tests {
    use super::*;

    #[test]
    fn new_id_below_the_cap_is_admitted() {
        assert!(!subscription_cap_reached(MAX_SUBSCRIPTIONS - 1, false));
    }

    #[test]
    fn new_id_at_the_cap_is_refused() {
        assert!(subscription_cap_reached(MAX_SUBSCRIPTIONS, false));
    }

    /// The post-AUTH replay at a full session: every REQ reuses a held id.
    #[test]
    fn replacing_a_held_id_at_the_cap_is_admitted() {
        assert!(!subscription_cap_reached(MAX_SUBSCRIPTIONS, true));
    }
}

#[cfg(test)]
mod deletion_gate_sql_tests {
    //! The kind-5 gate's batched lookup and the moderator's sealed-envelope
    //! removal, run against the real `events` / `event_tags` schema (migration
    //! 0004 plus the live v3 tag trigger) so the triggers behave as on D1.
    use super::*;
    use rusqlite::{params, Connection};

    const ME: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const THEM: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ADMIN: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const MIGRATION_0004: &str = include_str!("../../migrations/0004_event_tags.sql");

    fn id(n: u32) -> String {
        format!("{n:064x}")
    }

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
        c.execute_batch(crate::DELETED_EVENTS_CREATE_SQL).unwrap();
        c.execute_batch(crate::DELETED_ADDRESSES_CREATE_SQL)
            .unwrap();
        c.execute_batch(MIGRATION_0004).unwrap();
        // As `ensure_schema`: the column the v3 writer fills, then the writer.
        let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
        for s in crate::PROBE_BLIND_STMTS {
            c.execute_batch(s).unwrap();
        }
        c
    }

    fn store(c: &Connection, id: &str, author: &str, kind: i64, tags: serde_json::Value) {
        c.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?1, ?2, 1, ?3, ?4, 'c', 's')",
            params![id, author, kind, tags.to_string()],
        )
        .unwrap();
    }

    /// A sealed envelope (ADR-2017) wrapping `original`, by `author`.
    fn envelope_by(c: &Connection, envelope_id: &str, original: &str, author: &str) {
        store(
            c,
            envelope_id,
            author,
            42,
            serde_json::json!([
                ["e", "c".repeat(64), "", "root"],
                ["zk", "zone3", "1", "e".repeat(64)],
                ["sealed", original, "1"]
            ]),
        );
    }

    /// A sealed envelope by the migrator (an admin).
    fn envelope(c: &Connection, envelope_id: &str, original: &str) {
        envelope_by(c, envelope_id, original, ADMIN);
    }

    /// What `process_deletion` records for each well-formed target it is
    /// handed: the signer's claim.
    fn claim(c: &Connection, id: &str, signer: &str) {
        c.execute(crate::DELETED_EVENT_INSERT_SQL, params![id, signer, 500])
            .unwrap();
    }

    /// The gate as `member_deletion_gate` runs it, minus the recipient set.
    fn gate(c: &Connection, signer: &str, targets: &[&str]) -> Option<&'static str> {
        if !targets.iter().all(|t| is_canonical_event_id(t)) {
            return Some(DELETE_NOT_OWN_REFUSAL);
        }
        let rows = lookup(c, signer, targets);
        let classes: Vec<MemberTarget<'_>> = rows.iter().map(classify_member_target).collect();
        member_deletion_refusal(&classes, None)
    }

    fn lookup(c: &Connection, signer: &str, targets: &[&str]) -> Vec<DeletionTargetRow> {
        let ids = serde_json::to_string(targets).unwrap();
        c.prepare(crate::DELETION_TARGETS_CLASSIFY_SQL)
            .unwrap()
            .query_map(params![ids, signer], |r| {
                Ok(DeletionTargetRow {
                    target: r.get("target")?,
                    pubkey: r.get("pubkey")?,
                    kind: r.get("kind")?,
                    tags: r.get("tags")?,
                    sealed: r.get("sealed")?,
                    tombstoned: r.get("tombstoned")?,
                })
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// `delete_sealed_envelopes` against SQLite: look up, keep admin-authored
    /// rows (`admins` stands in for the admin cache), tombstone each envelope
    /// from its row (what `TombstoneTarget::RegularEvent` runs), then delete it.
    fn moderator_removes_envelopes(
        c: &Connection,
        targets: &[&str],
        admins: &[&str],
        now: i64,
    ) -> Vec<String> {
        let ids = serde_json::to_string(targets).unwrap();
        let mut rows: Vec<(String, String)> = c
            .prepare(crate::SEALED_ENVELOPES_FOR_SQL)
            .unwrap()
            .query_map(params![ids], |r| Ok((r.get("id")?, r.get("pubkey")?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        rows.sort();
        let found: Vec<String> = admin_envelopes(&rows, admins)
            .into_iter()
            .map(String::from)
            .collect();
        for e in &found {
            c.execute(crate::TOMBSTONE_EVENT_ROW_SQL, params![e, now])
                .unwrap();
            c.execute(crate::SEALED_ENVELOPE_DELETE_SQL, params![e])
                .unwrap();
        }
        found
    }

    fn count(c: &Connection, sql: &str) -> i64 {
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn ids_left(c: &Connection) -> Vec<String> {
        c.prepare("SELECT id FROM events ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn own_targets_pass_and_are_not_returned() {
        let c = db();
        store(&c, &id(1), ME, 42, serde_json::json!([]));
        store(&c, &id(2), ME, 1, serde_json::json!([]));
        assert!(lookup(&c, ME, &[&id(1), &id(2)]).is_empty());
        assert_eq!(gate(&c, ME, &[&id(1), &id(2)]), None);
    }

    #[test]
    fn an_id_with_no_row_refuses_even_beside_own_targets() {
        let c = db();
        store(&c, &id(1), ME, 42, serde_json::json!([]));
        assert_eq!(gate(&c, ME, &[&id(9)]), Some(DELETE_NOT_OWN_REFUSAL));
        assert_eq!(
            gate(&c, ME, &[&id(1), &id(9)]),
            Some(DELETE_NOT_OWN_REFUSAL),
            "own plus junk is refused whole"
        );
    }

    #[test]
    fn an_uppercase_rendering_of_an_own_or_foreign_id_refuses() {
        let c = db();
        store(&c, &id(0xab), THEM, 42, serde_json::json!([]));
        let upper = id(0xab).to_ascii_uppercase();
        assert_eq!(gate(&c, ME, &[&upper]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn another_authors_row_refuses_beside_own_and_unknown_ones() {
        let c = db();
        store(&c, &id(1), ME, 42, serde_json::json!([]));
        store(&c, &id(2), THEM, 42, serde_json::json!([]));
        assert_eq!(
            gate(&c, ME, &[&id(1), &id(2), &id(9)]),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
    }

    #[test]
    fn re_deleting_an_already_deleted_own_event_is_accepted() {
        // First deletion: own row, accepted; process_deletion claims and deletes.
        let c = db();
        store(&c, &id(1), ME, 42, serde_json::json!([]));
        assert_eq!(gate(&c, ME, &[&id(1)]), None);
        claim(&c, &id(1), ME);
        c.execute("DELETE FROM events WHERE id = ?1", params![id(1)])
            .unwrap();
        // A retry, a second device or a re-broadcast of the same kind-5.
        assert_eq!(gate(&c, ME, &[&id(1)]), None);
        // Mixed with a live own event.
        store(&c, &id(2), ME, 42, serde_json::json!([]));
        assert_eq!(gate(&c, ME, &[&id(1), &id(2)]), None);
        // Still refused beside junk.
        assert_eq!(
            gate(&c, ME, &[&id(1), &id(9)]),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
    }

    #[test]
    fn another_signers_tombstone_vouches_for_nothing() {
        let c = db();
        claim(&c, &id(1), THEM);
        assert_eq!(gate(&c, ME, &[&id(1)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn a_tombstone_never_makes_a_stored_foreign_row_the_signers() {
        let c = db();
        store(&c, &id(1), THEM, 42, serde_json::json!([]));
        claim(&c, &id(1), ME);
        let rows = lookup(&c, ME, &[&id(1)]);
        assert_eq!(rows[0].tombstoned, 0.0);
        assert_eq!(gate(&c, ME, &[&id(1)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn a_sealed_original_is_refused_for_a_member_even_with_a_tombstone() {
        let c = db();
        store(&c, &id(1), ME, 42, serde_json::json!([]));
        envelope(&c, &id(100), &id(2));
        assert_eq!(gate(&c, ME, &[&id(2)]), Some(DELETE_NOT_OWN_REFUSAL));
        assert_eq!(
            gate(&c, ME, &[&id(1), &id(2)]),
            Some(DELETE_NOT_OWN_REFUSAL)
        );
        // A claim written before this gate (or by the kind-5 backfill) does
        // not reopen it.
        claim(&c, &id(2), ME);
        let rows = lookup(&c, ME, &[&id(2)]);
        assert_eq!((rows[0].sealed, rows[0].tombstoned), (1.0, 1.0));
        assert_eq!(gate(&c, ME, &[&id(2)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn a_stored_foreign_row_named_by_an_envelope_stays_foreign() {
        // The plaintext was not purged yet: its row decides, not the envelope.
        let c = db();
        store(&c, &id(2), THEM, 42, serde_json::json!([]));
        envelope(&c, &id(100), &id(2));
        let rows = lookup(&c, ME, &[&id(2)]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].sealed, 0.0);
        assert_eq!(gate(&c, ME, &[&id(2)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn a_sealed_tag_on_another_kind_vouches_for_nothing() {
        let c = db();
        store(
            &c,
            &id(100),
            THEM,
            1,
            serde_json::json!([["sealed", id(2), "1"]]),
        );
        assert_eq!(gate(&c, ME, &[&id(2)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn once_the_envelope_goes_the_original_is_unknown_again() {
        // `trg_event_tags_ad` drops the envelope's tag rows with it.
        let c = db();
        envelope(&c, &id(100), &id(2));
        c.execute("DELETE FROM events WHERE id = ?1", params![id(100)])
            .unwrap();
        assert_eq!(gate(&c, ME, &[&id(2)]), Some(DELETE_NOT_OWN_REFUSAL));
    }

    #[test]
    fn a_foreign_wrap_returns_its_tags_and_nothing_else_does() {
        let c = db();
        let wrap_tags = serde_json::json!([["p", ME]]);
        store(&c, &id(1), "e".repeat(64).as_str(), 1059, wrap_tags.clone());
        store(&c, &id(2), THEM, 42, serde_json::json!([["p", ME]]));
        let rows = lookup(&c, ME, &[&id(1), &id(2)]);
        let by = |n: u32| rows.iter().find(|r| r.target == id(n)).unwrap();
        assert_eq!(by(1).tags.as_deref(), Some(wrap_tags.to_string().as_str()));
        assert_eq!(by(1).kind, Some(1059.0));
        assert_eq!(by(2).tags, None);
    }

    #[test]
    fn two_thousand_targets_are_one_statement() {
        let c = db();
        let owned: Vec<String> = (1..=2_000).map(id).collect();
        for t in &owned[..1_999] {
            store(&c, t, ME, 42, serde_json::json!([]));
        }
        let targets: Vec<&str> = owned.iter().map(String::as_str).collect();
        let rows = lookup(&c, ME, &targets);
        assert_eq!(rows.len(), 1, "only the one id with no row comes back");
        assert_eq!(rows[0].target, id(2_000));
        assert_eq!(gate(&c, ME, &targets), Some(DELETE_NOT_OWN_REFUSAL));
        claim(&c, &id(2_000), ME);
        assert_eq!(gate(&c, ME, &targets), None);
    }

    #[test]
    fn a_moderator_removes_and_tombstones_the_envelope_only() {
        let c = db();
        envelope(&c, &id(100), &id(2));
        envelope(&c, &id(101), &id(3)); // an unrelated original
        store(
            &c,
            &id(102),
            THEM,
            1,
            serde_json::json!([["sealed", id(2), "1"]]),
        ); // another kind carrying the same tag
        let removed = moderator_removes_envelopes(&c, &[&id(2), &id(9)], &[ADMIN], 1_000);
        assert_eq!(removed, vec![id(100)]);
        assert_eq!(ids_left(&c), vec![id(101), id(102)]);
        let tombstones: Vec<(String, String, i64)> = c
            .prepare("SELECT id, pubkey, deleted_at FROM deleted_events")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(
            tombstones,
            vec![(id(100), ADMIN.to_string(), 1_000)],
            "the envelope is tombstoned under its real author"
        );
        assert_eq!(
            count(
                &c,
                &format!(
                    "SELECT count(*) FROM event_tags WHERE event_id = '{}'",
                    id(100)
                )
            ),
            0,
            "the delete trigger drops the envelope's tag rows"
        );
        // The re-insert guard now refuses the envelope from its author.
        let refused: i64 = c
            .query_row(crate::IS_DELETED_ID_SQL, params![id(100), ADMIN], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(refused, 1);
    }

    #[test]
    fn a_moderator_leaves_kind42s_that_only_look_like_envelopes() {
        // Stored before the ADR-2017 ingest gate: a kind-42 carrying a
        // `sealed` tag naming the target but not an envelope's shape.
        let c = db();
        let chan = serde_json::json!(["e", "c".repeat(64), "", "root"]);
        store(
            &c,
            &id(100),
            THEM,
            42,
            serde_json::json!([chan, ["sealed", id(2), "1"]]),
        ); // no `zk` tag
        store(
            &c,
            &id(101),
            THEM,
            42,
            serde_json::json!([
                chan,
                ["zk", "zone3", "1", "e".repeat(64)],
                ["sealed", id(2)]
            ]),
        ); // no version
        store(
            &c,
            &id(102),
            THEM,
            42,
            serde_json::json!([
                chan,
                ["zk", "zone3", "1", "e".repeat(64)],
                ["sealed", id(2), "v1"]
            ]),
        ); // non-decimal version
        envelope_by(&c, &id(103), &id(2), THEM); // full shape, but not by an admin
        let removed = moderator_removes_envelopes(&c, &[&id(2)], &[ADMIN], 1_000);
        assert!(removed.is_empty());
        assert_eq!(ids_left(&c), vec![id(100), id(101), id(102), id(103)]);
        assert_eq!(count(&c, "SELECT count(*) FROM deleted_events"), 0);
        // The full-shape row is matched; only the admin filter keeps it.
        let ids = serde_json::to_string(&[id(2)]).unwrap();
        let matched: Vec<String> = c
            .prepare(crate::SEALED_ENVELOPES_FOR_SQL)
            .unwrap()
            .query_map(params![ids], |r| r.get("id"))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(matched, vec![id(103)]);
    }

    #[test]
    fn the_moderator_lookup_finds_nothing_for_plain_targets() {
        let c = db();
        store(&c, &id(2), THEM, 42, serde_json::json!([]));
        assert!(moderator_removes_envelopes(&c, &[&id(2)], &[ADMIN], 1_000).is_empty());
        assert_eq!(count(&c, "SELECT count(*) FROM events"), 1);
    }
}

#[cfg(test)]
mod topic_tag_gate_tests {
    //! Sealed replies carry their topic as an outer `["e", topic, "", "reply"]`
    //! tag (nostr-bbs-core sealed.rs, check 7). A `#e:[topic]` REQ or COUNT
    //! therefore selects them, and these tests pin that every read decision
    //! still comes from the root-marked CHANNEL tag, never from the topic id
    //! (which has no channel_zones row and would be "unscoped", i.e. open).
    use super::*;
    use crate::zone_config::ZoneConfig;
    use nostr_bbs_core::keys::SecretKey;
    use nostr_bbs_core::{sign_event, UnsignedEvent};
    use nostr_bbs_sealed_original::{reply_root_of, seal_original};

    fn tag(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(
            r#"[{"id":"zone2","required_cohorts":["minimoonoir"],"visibility":"locked","encrypted":true}]"#,
        )
    }

    fn viewer(cohorts: &[&str], authed: bool) -> ViewerContext {
        ViewerContext {
            session_pubkey: authed.then(|| "s".repeat(64)),
            access_pubkey: authed.then(|| "s".repeat(64)),
            is_admin: false,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: false,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    /// A real sealed reply: channel `chan`, topic `topic`, plus a quote and a
    /// mention that must stay inside.
    fn sealed_reply(chan: &str, topic: &str) -> NostrEvent {
        let author = SecretKey::from_bytes([0x11; 32]).unwrap();
        let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
        let zone = SecretKey::from_bytes([0x33; 32]).unwrap();
        let signing_key = nostr_bbs_core::keys::signing_key_from_bytes(author.as_bytes()).unwrap();
        let original = sign_event(
            UnsignedEvent {
                pubkey: author.public_key().to_hex(),
                created_at: 1_700_000_000,
                kind: 42,
                tags: vec![
                    tag(&["e", chan, "", "root"]),
                    tag(&["e", &"b".repeat(64), "", "quote"]),
                    tag(&["e", topic, "", "reply"]),
                    tag(&["p", &"f".repeat(64)]),
                ],
                content: "a reply".into(),
            },
            &signing_key,
        )
        .unwrap();
        seal_original(
            &original,
            "zone2",
            1,
            &zone.public_key().to_hex(),
            &migrator,
        )
        .unwrap()
    }

    #[test]
    fn a_sealed_reply_is_governed_by_its_channel_never_its_topic() {
        let chan = "c".repeat(64);
        let topic = "a".repeat(64);
        let env = sealed_reply(&chan, &topic);
        assert_eq!(
            reply_root_of(&env),
            Some(topic.as_str()),
            "the topic is outside"
        );
        // Read path (authorize_event) and COUNT grouping use channel_tag.
        assert_eq!(
            filter::zone_channel_id(&env).as_deref(),
            Some(chan.as_str())
        );
        assert_eq!(filter::channel_tag(&env).as_deref(), Some(chan.as_str()));
        // Readers that take the first `e` tag still see the channel: the
        // topic tag is appended last. (The write gate uses channel_tag.)
        assert_eq!(filter::tag_value(&env, "e").as_deref(), Some(chan.as_str()));
    }

    #[test]
    fn a_topic_req_matches_the_reply_and_the_channel_gate_decides() {
        let chan = "c".repeat(64);
        let topic = "a".repeat(64);
        let env = sealed_reply(&chan, &topic);
        let f: NostrFilter =
            serde_json::from_value(serde_json::json!({"kinds": [42], "#e": [topic]})).unwrap();
        assert!(
            filter::event_matches_filters(&env, &[f]),
            "#e:[topic] selects it"
        );

        // Its channel is bound to zone2 (Locked): the decision per viewer.
        let zone = Some("zone2");
        let decide = |ctx: &ViewerContext| {
            matches!(
                channel_read_decision(env.kind, zone, &zones(), ctx),
                ReadDecision::Deliver
            )
        };
        assert!(!decide(&viewer(&[], false)), "anonymous: withheld");
        assert!(!decide(&viewer(&["other"], true)), "non-member: withheld");
        assert!(decide(&viewer(&["minimoonoir"], true)), "member: delivered");
        let mut admin = viewer(&[], true);
        admin.is_admin = true;
        assert!(decide(&admin), "admin: delivered");
    }

    #[test]
    fn a_topic_root_list_query_is_gated_by_the_roots_channel() {
        // A sealed root carries ["t","topic"] (decision ii); the section's
        // root list is {"kinds":[42],"#t":["topic"],"#e":[channel]}.
        let chan = "c".repeat(64);
        let author = SecretKey::from_bytes([0x11; 32]).unwrap();
        let migrator = SecretKey::from_bytes([0x22; 32]).unwrap();
        let zone = SecretKey::from_bytes([0x33; 32]).unwrap();
        let signing_key = nostr_bbs_core::keys::signing_key_from_bytes(author.as_bytes()).unwrap();
        let root = sign_event(
            UnsignedEvent {
                pubkey: author.public_key().to_hex(),
                created_at: 1_700_000_000,
                kind: 42,
                tags: vec![tag(&["e", &chan, "", "root"])],
                content: "#economics".into(),
            },
            &signing_key,
        )
        .unwrap();
        let env = seal_original(&root, "zone2", 1, &zone.public_key().to_hex(), &migrator).unwrap();
        assert!(env.tags.contains(&tag(&["t", "topic"])));
        let f: NostrFilter = serde_json::from_value(
            serde_json::json!({"kinds": [42], "#t": ["topic"], "#e": [chan]}),
        )
        .unwrap();
        assert!(filter::event_matches_filters(&env, &[f]));
        assert_eq!(
            filter::zone_channel_id(&env).as_deref(),
            Some(chan.as_str())
        );
        let decide = |ctx: &ViewerContext| {
            matches!(
                channel_read_decision(env.kind, Some("zone2"), &zones(), ctx),
                ReadDecision::Deliver
            )
        };
        assert!(!decide(&viewer(&[], false)), "anonymous: no roots");
        assert!(!decide(&viewer(&["other"], true)), "non-member: no roots");
        assert!(decide(&viewer(&["minimoonoir"], true)), "member: the roots");
    }

    #[test]
    fn the_topic_id_would_fail_open_which_is_why_it_is_never_looked_up() {
        // Documents the hazard the tests above exclude: a channel id with no
        // channel_zones row is unscoped, so deciding by the TOPIC id would
        // deliver zone content to anyone.
        assert!(matches!(
            channel_read_decision(42, None, &zones(), &viewer(&[], false)),
            ReadDecision::Deliver
        ));
    }

    #[test]
    fn channel_definitions_follow_zone_visibility_for_non_members() {
        let z = ZoneConfig::from_json(
            r#"[{"id":"locked","required_cohorts":["m"],"visibility":"locked"},
                {"id":"hidden","required_cohorts":["m"],"visibility":"hidden"}]"#,
        );
        let anon = viewer(&[], false);
        assert!(matches!(
            channel_read_decision(40, Some("locked"), &z, &anon),
            ReadDecision::Deliver
        ));
        assert!(matches!(
            channel_read_decision(40, Some("hidden"), &z, &anon),
            ReadDecision::Withhold
        ));
        assert!(matches!(
            channel_read_decision(42, Some("locked"), &z, &anon),
            ReadDecision::Withhold
        ));
    }
}

#[cfg(test)]
mod zone_lookup_failure_tests {
    //! Security review F3: an unanswered channel_zones lookup must fail
    //! closed. "No row" (unscoped, public) is only ever a lookup that ran.
    use super::*;
    use crate::trust::ZoneLookupError;
    use crate::zone_config::ZoneConfig;

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(r#"[{"id":"zone2","required_cohorts":["m"],"visibility":"locked"}]"#)
    }

    fn viewer(cohorts: &[&str], authed: bool) -> ViewerContext {
        ViewerContext {
            session_pubkey: authed.then(|| "s".repeat(64)),
            access_pubkey: authed.then(|| "s".repeat(64)),
            is_admin: false,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: false,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    #[test]
    fn an_injected_lookup_error_withholds_every_channel_kind_from_everyone() {
        let failed: Result<Option<String>, ZoneLookupError> = Err(ZoneLookupError);
        for kind in [40, 41, 42] {
            for ctx in [
                viewer(&[], false),
                viewer(&["x"], true),
                viewer(&["m"], true),
            ] {
                assert!(
                    matches!(
                        channel_read_decision_for(kind, &failed, &zones(), &ctx),
                        ReadDecision::Withhold
                    ),
                    "kind {kind}"
                );
            }
        }
        // Whereas a lookup that ran and found no row is unscoped, and one
        // that found zone2 gates by membership.
        let none: Result<Option<String>, ZoneLookupError> = Ok(None);
        assert!(matches!(
            channel_read_decision_for(42, &none, &zones(), &viewer(&[], false)),
            ReadDecision::Deliver
        ));
        let bound: Result<Option<String>, ZoneLookupError> = Ok(Some("zone2".into()));
        assert!(matches!(
            channel_read_decision_for(42, &bound, &zones(), &viewer(&["m"], true)),
            ReadDecision::Deliver
        ));
        assert!(matches!(
            channel_read_decision_for(42, &bound, &zones(), &viewer(&[], false)),
            ReadDecision::Withhold
        ));
    }

    #[test]
    fn an_injected_lookup_error_refuses_the_write() {
        assert!(zone_for_write(Err(ZoneLookupError)).is_err());
        assert_eq!(zone_for_write(Ok(None)), Ok(None));
        assert_eq!(
            zone_for_write(Ok(Some("zone2".into()))),
            Ok(Some("zone2".into()))
        );
    }
}

#[cfg(test)]
mod reference_kind_gate_tests {
    //! Security review F4: reactions (7), comments (1111) and reports (1984)
    //! on zone messages follow the referenced message's zone.
    use super::*;
    use crate::zone_config::ZoneConfig;

    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(
            r#"[{"id":"zone2","required_cohorts":["m"],"visibility":"locked","encrypted":true},
                {"id":"pub","required_cohorts":[],"visibility":"public"}]"#,
        )
    }

    fn viewer(cohorts: &[&str], authed: bool) -> ViewerContext {
        ViewerContext {
            session_pubkey: authed.then(|| "s".repeat(64)),
            access_pubkey: authed.then(|| "s".repeat(64)),
            is_admin: false,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: false,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    fn ev(kind: u64, tags: Vec<Vec<&str>>) -> NostrEvent {
        NostrEvent {
            id: "1".repeat(64),
            pubkey: "a".repeat(64),
            created_at: 1,
            kind,
            tags: tags
                .into_iter()
                .map(|t| t.into_iter().map(String::from).collect())
                .collect(),
            content: "x".into(),
            sig: "0".repeat(128),
        }
    }

    #[test]
    fn reference_targets_cover_e_and_uppercase_e_deduplicated() {
        let target = "B".repeat(64);
        let c = ev(
            1111,
            vec![
                vec!["E", &target],
                vec!["e", &"b".repeat(64)],
                vec!["e", &"c".repeat(64)],
                vec!["p", "x"],
            ],
        );
        assert_eq!(reference_targets(&c), vec!["b".repeat(64), "c".repeat(64)]);
        assert!(reference_targets(&ev(1984, vec![vec!["p", "x", "spam"]])).is_empty());
        for kind in [7, 1111, 1984] {
            assert!(is_reference_kind(kind));
        }
        assert!(!is_reference_kind(42));
    }

    /// Every form a reference takes counts, an id or an address, and one thing
    /// named twice counts once.
    #[test]
    fn every_reference_form_names_its_target() {
        let id = "b".repeat(64);
        let address = format!("30302:{}:Card", "a".repeat(64));
        for name in ["e", "E", "q", "a", "A"] {
            for (value, target) in [
                (&id, &id),
                (&id.to_uppercase(), &id),
                (&address, &address),
                (&"neither".to_string(), &"neither".to_string()),
            ] {
                let named = reference_targets(&ev(1111, vec![vec![name, value, "", "x"]]));
                assert_eq!(named, vec![target.clone()], "{name} {value}");
            }
            assert!(reference_targets(&ev(7, vec![vec![name], vec![name, ""]])).is_empty());
        }
        // Only the author of an address is lower-cased. What is no address, but
        // has a colon, is not made into one.
        let spelt = format!("30302:{}:Card", "A".repeat(64));
        for name in ["e", "q", "a", "A", "board"] {
            let named = reference_targets(&ev(1111, vec![vec![name, &spelt]]));
            assert_eq!(named, vec![address.clone()], "{name}");
        }
        for odd in [
            format!("030302:{}:Card", "A".repeat(64)),
            format!("30302:{}", "A".repeat(64)),
            "Neither:Nor".to_string(),
        ] {
            let named = reference_targets(&ev(1111, vec![vec!["a", &odd]]));
            assert_eq!(named, vec![odd]);
        }
        // A `board` tag counts when it holds an address.
        for (value, count) in [(address.as_str(), 1), ("skating", 0)] {
            let named = reference_targets(&ev(7, vec![vec!["board", value]]));
            assert_eq!(named.len(), count, "{value}");
        }
        for name in ["p", "k", "K", "P", "t", "r", "i", "I", "d", "report"] {
            assert!(
                reference_targets(&ev(1111, vec![vec![name, &id]])).is_empty(),
                "{name}"
            );
        }
        let twice = vec![
            vec!["A", &address],
            vec!["a", &address],
            vec!["E", &id],
            vec!["q", &id],
        ];
        assert_eq!(reference_targets(&ev(1111, twice)), vec![address, id]);
    }

    fn placed(zone: &str, rule: ZoneRule) -> RefScope {
        use super::super::reference_lookup::RefZone;
        let zone = zone.into();
        RefScope::Within(vec![RefZone { zone, rule }.into()])
    }

    /// What is said about a private message is for its sender and recipients,
    /// and about a moderation event for whoever may read that.
    #[test]
    fn a_protected_reference_is_for_those_who_may_read_its_target() {
        use super::super::reference_lookup::own_places;
        let person = |c: &str| c.repeat(64);
        let (sender, recipient, inbox) = (person("a"), person("b"), person("c"));
        let scope = |kind: u64, to: &str, mode: AuthMode| {
            let limits: Vec<Limit> = own_places(&ev(kind, vec![vec!["p", to]]), None, None, mode)
                .into_iter()
                .map(|place| match place {
                    Place::Within(limit) => limit,
                    other => panic!("{other:?}"),
                })
                .collect();
            if limits.is_empty() {
                RefScope::Unscoped
            } else {
                RefScope::Within(limits)
            }
        };
        let who = |key: Option<&str>, inbox_keys: &[&str], admin: bool| {
            let mut ctx = viewer(&["m"], true);
            ctx.session_pubkey = key.map(String::from);
            ctx.access_pubkey = key.map(String::from);
            ctx.recipient_keys = inbox_keys.iter().map(|k| k.to_string()).collect();
            ctx.is_admin = admin;
            ctx.viewer_is_admin = admin;
            ctx
        };
        // Reading and writing agree, for each of the three kinds.
        let may = |scope: &RefScope, ctx: &ViewerContext| {
            let decision = reference_read_decision(scope, &zones(), ctx, false);
            let reads = matches!(decision, ReadDecision::Deliver);
            let writer = Person {
                pubkey: ctx.session_pubkey.as_deref(),
                inbox_keys: &ctx.recipient_keys,
                cohorts: &ctx.viewer_cohorts,
                is_admin: ctx.is_admin,
            };
            for kind in [7u64, 1111, 1984] {
                let refusal = reference_write_rejection(
                    scope,
                    kind,
                    ctx.is_admin,
                    |limit| limit.shown_to(&writer, |_| true),
                    |_| true,
                    |_| false,
                    |_| false,
                );
                let expected = (!reads).then_some("blocked: referenced event unknown");
                assert_eq!(refusal, expected, "{kind}");
            }
            reads
        };
        for mode in [AuthMode::Nip42, AuthMode::Allowlist] {
            for kind in [4u64, 13, 14, 1059] {
                let direct = scope(kind, &recipient, mode);
                assert!(may(&direct, &who(Some(&sender), &[], false)), "{kind}");
                assert!(may(&direct, &who(Some(&recipient), &[], false)), "{kind}");
                assert!(!may(&direct, &who(Some(&person("d")), &[], false)));
                assert!(!may(&direct, &who(Some(&person("d")), &[], true)), "admin");
                assert!(!may(&direct, &who(None, &[], false)), "signed out");
                // One of the reader's own inbox keys, for a gift wrap.
                let to_key = scope(kind, &inbox, mode);
                let owner = who(Some(&recipient), &[&inbox], false);
                assert_eq!(may(&to_key, &owner), kind == 1059, "{kind}");
            }
            for kind in 30910..=30916 {
                let event = scope(kind, &recipient, mode);
                assert!(may(&event, &who(Some(&person("d")), &[], false)), "{kind}");
                let open = mode == AuthMode::Allowlist;
                assert_eq!(may(&event, &who(None, &[], false)), open, "{kind}");
            }
        }
    }

    /// What is said about a calendar event is for whoever is shown that event
    /// in full, as its answers are.
    #[test]
    fn a_calendar_reference_is_read_by_those_shown_the_event_in_full() {
        let zones = ZoneConfig::from_json(
            r#"[{"id":"family","required_cohorts":["family","friends"],"visibility":"hidden"},
                {"id":"friends","required_cohorts":["friends"],"visibility":"hidden"}]"#,
        );
        let venue = nostr_bbs_core::VENUE_PRIMARY.to_string();
        let sent = |scope: &RefScope, ctx: &ViewerContext| {
            matches!(
                reference_read_decision(scope, &zones, ctx, false),
                ReadDecision::Deliver
            )
        };
        let friend = viewer(&["friends"], true);
        let family = viewer(&["family"], true);
        for venue in [None, Some(venue)] {
            // A busy time, or nothing, is what a friend is shown of it.
            let event = placed("family", ZoneRule::Calendar(venue));
            assert!(!sent(&event, &friend));
            assert!(!sent(&event, &viewer(&[], false)));
            assert!(sent(&event, &family));
        }
        assert!(sent(&placed("friends", ZoneRule::Calendar(None)), &friend));
        // Posts and cards go by the zone's own readers.
        for rule in [ZoneRule::Post, ZoneRule::Quote] {
            assert!(sent(&placed("family", rule.clone()), &friend));
            assert!(!sent(&placed("friends", rule), &viewer(&["x"], true)));
        }
        let mut admin = viewer(&[], true);
        admin.viewer_is_admin = true;
        admin.is_admin = true;
        assert!(sent(&placed("family", ZoneRule::Calendar(None)), &admin));
    }

    /// (sees it, may write there) → (reaction and comment, report).
    #[test]
    fn writing_about_something_takes_the_access_its_place_asks_for() {
        let calendar = ZoneRule::Calendar(None);
        for (rule, sees, writes, reacts, reports) in [
            (ZoneRule::Post, true, true, true, true),
            (ZoneRule::Post, true, false, false, true),
            (ZoneRule::Quote, true, false, true, true),
            (ZoneRule::Quote, false, true, false, false),
            (calendar.clone(), true, true, true, true),
            (calendar.clone(), true, false, false, true),
            (calendar, false, true, false, false),
        ] {
            let scope = placed("zone2", rule);
            for (kind, allowed) in [(7, reacts), (1111, reacts), (1984, reports)] {
                let answer = |is_admin: bool, encrypted: bool| {
                    reference_write_rejection(
                        &scope,
                        kind,
                        is_admin,
                        |_| sees,
                        |_| writes,
                        |_| encrypted,
                        |_| false,
                    )
                };
                let refusal = (!allowed).then_some(if sees {
                    "zone access denied"
                } else {
                    REFERENCE_UNKNOWN_REFUSAL
                });
                assert_eq!(answer(false, false), refusal, "{scope:?} {kind}");
                assert_eq!(answer(true, false), None, "{scope:?} {kind}");
                // An encrypted zone takes no readable comment on anything in it.
                let readable = "blocked: encrypted zone requires zone-key ciphertext";
                let refusal = (kind == 1111).then_some(readable);
                assert_eq!(answer(true, true), refusal, "{scope:?} {kind}");
            }
        }
    }

    #[test]
    fn each_reference_kind_on_a_zone_message_is_read_by_members_only() {
        let scope = RefScope::Within(vec!["zone2".into()]);
        for _kind in [7u64, 1111, 1984] {
            let d = |ctx: &ViewerContext| reference_read_decision(&scope, &zones(), ctx, false);
            assert!(
                matches!(d(&viewer(&[], false)), ReadDecision::Withhold),
                "anonymous"
            );
            assert!(
                matches!(d(&viewer(&["x"], true)), ReadDecision::Withhold),
                "non-member"
            );
            assert!(
                matches!(d(&viewer(&["m"], true)), ReadDecision::Deliver),
                "member"
            );
        }
        // Every referenced zone must be readable.
        let two = RefScope::Within(vec!["pub".into(), "zone2".into()]);
        assert!(matches!(
            reference_read_decision(&two, &zones(), &viewer(&[], false), false),
            ReadDecision::Withhold
        ));
        // Public and unscoped targets stay readable to anyone.
        let public = RefScope::Within(vec!["pub".into()]);
        assert!(matches!(
            reference_read_decision(&public, &zones(), &viewer(&[], false), false),
            ReadDecision::Deliver
        ));
        assert!(matches!(
            reference_read_decision(&RefScope::Unscoped, &zones(), &viewer(&[], false), false),
            ReadDecision::Deliver
        ));
    }

    #[test]
    fn what_names_an_unknown_target_is_read_by_its_author_only() {
        for u in [RefScope::Unknown, RefScope::Unavailable] {
            assert!(matches!(
                reference_read_decision(&u, &zones(), &viewer(&["m"], true), false),
                ReadDecision::Withhold
            ));
            assert!(
                matches!(
                    reference_read_decision(&u, &zones(), &viewer(&[], true), true),
                    ReadDecision::Deliver
                ),
                "author"
            );
            let mut admin = viewer(&[], true);
            admin.is_admin = true;
            assert!(matches!(
                reference_read_decision(&u, &zones(), &admin, false),
                ReadDecision::Withhold
            ));
        }
    }

    #[test]
    fn writes_need_zone_access_and_comments_in_encrypted_zones_need_ciphertext() {
        let z = RefScope::Within(vec!["zone2".into()]);
        let enc = |zone: &str| zone == "zone2";
        let yes = |_: &str| true;
        let no = |_: &str| false;
        let sees = |_: &Limit| true;
        let blind = |_: &Limit| false;
        // Not a reader: refused for every kind, as for what is not there.
        for kind in [7u64, 1111, 1984] {
            for refusal in [
                reference_write_rejection(&z, kind, false, blind, no, enc, yes),
                reference_write_rejection(&z, kind, false, blind, yes, enc, no),
            ] {
                assert_eq!(refusal, Some(REFERENCE_UNKNOWN_REFUSAL));
            }
        }
        // Read-only member: may report (finding 5), may not react or comment.
        assert_eq!(
            reference_write_rejection(&z, 1984, false, sees, no, enc, no),
            None
        );
        assert!(reference_write_rejection(&z, 7, false, sees, no, enc, yes).is_some());
        assert!(reference_write_rejection(&z, 1111, false, sees, no, enc, yes).is_some());
        // Writer: a reaction passes; a plaintext comment does not.
        assert_eq!(
            reference_write_rejection(&z, 7, false, sees, yes, enc, no),
            None
        );
        assert_eq!(
            reference_write_rejection(&z, 1111, false, sees, yes, enc, no),
            Some("blocked: encrypted zone requires zone-key ciphertext")
        );
        assert_eq!(
            reference_write_rejection(&z, 1111, false, sees, yes, enc, yes),
            None
        );
        // Admins skip the access check but not the ciphertext rule.
        assert!(reference_write_rejection(&z, 1111, true, blind, no, enc, no).is_some());
        // Unknown targets: refused, whoever writes.
        for kind in [7u64, 1111, 1984] {
            for is_admin in [true, false] {
                assert_eq!(
                    reference_write_rejection(
                        &RefScope::Unknown,
                        kind,
                        is_admin,
                        sees,
                        yes,
                        enc,
                        yes
                    ),
                    Some("blocked: referenced event unknown"),
                    "kind {kind}, admin {is_admin}"
                );
            }
        }
        assert_eq!(
            reference_write_rejection(&RefScope::Unscoped, 1111, false, blind, no, enc, no),
            None
        );
    }

    /// A failed lookup is never read as "not an encrypted post": a readable
    /// comment on one is refused to admins when the lookup works, so nobody
    /// writes about a target the relay could not look up.
    #[test]
    fn nobody_writes_about_a_target_that_could_not_be_looked_up() {
        let yes = |_: &str| true;
        let no = |_: &str| false;
        let sees = |_: &Limit| true;
        for kind in [7u64, 1111, 1984] {
            for is_admin in [true, false] {
                for ciphertext in [true, false] {
                    assert_eq!(
                        reference_write_rejection(
                            &RefScope::Unavailable,
                            kind,
                            is_admin,
                            sees,
                            yes,
                            no,
                            |_| ciphertext
                        ),
                        Some(REFERENCE_LOOKUP_REFUSAL),
                        "kind {kind}, admin {is_admin}"
                    );
                }
            }
        }
        // Read as an unknown target is: by its author.
        let read = |admin: bool, author: bool| {
            let mut ctx = viewer(&["m"], true);
            ctx.is_admin = admin;
            let d = reference_read_decision(&RefScope::Unavailable, &zones(), &ctx, author);
            matches!(d, ReadDecision::Deliver)
        };
        assert!(!read(false, false));
        assert!(!read(true, false) && read(false, true));
    }

    #[test]
    fn a_stored_target_resolves_to_its_root_marked_channel() {
        let chan = "c".repeat(64);
        let msg = ev(
            42,
            vec![
                vec!["e", &"t".repeat(64), "", "reply"],
                vec!["e", &chan, "", "root"],
            ],
        );
        assert_eq!(stored_target_channel(&msg).as_deref(), Some(chan.as_str()));
        let def = ev(40, vec![]);
        assert_eq!(
            stored_target_channel(&def).as_deref(),
            Some("1".repeat(64).as_str())
        );
        assert_eq!(stored_target_channel(&ev(1, vec![])), None);
    }
}

#[cfg(test)]
mod channel_placement_tests {
    //! Security review F2 (and finding 3): a kind-42 must be placed in a real
    //! channel named by its exact id, and a reply's topic must be a kind-42
    //! in that same channel.
    use super::{channel_write_rejection, TargetLookupError};
    use TargetLookupError::{Missing, Unavailable};

    fn ok(c: &[&str]) -> Result<Vec<String>, TargetLookupError> {
        Ok(c.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn a_message_in_a_known_channel_with_a_same_channel_topic_is_accepted() {
        assert_eq!(channel_write_rejection("chan", &ok(&["chan"]), None), None);
        assert_eq!(
            channel_write_rejection("chan", &ok(&["chan"]), Some(&ok(&["chan"]))),
            None
        );
    }

    #[test]
    fn an_unknown_or_non_channel_target_is_refused() {
        for known in [
            Err(Missing),
            ok(&[]),
            ok(&["other"]),
            ok(&["chan", "other"]),
        ] {
            assert!(
                channel_write_rejection("chan", &known, None).is_some(),
                "{known:?}"
            );
        }
    }

    #[test]
    fn a_failed_lookup_is_refused_as_one_to_try_again() {
        let failed = Err(Unavailable);
        for reason in [
            channel_write_rejection("chan", &failed, None),
            channel_write_rejection("chan", &ok(&["chan"]), Some(&failed)),
        ] {
            let reason = reason.unwrap();
            assert!(reason.starts_with("error: "), "{reason}");
            assert!(reason.ends_with("try again"), "{reason}");
        }
    }

    #[test]
    fn a_mixed_case_alias_of_a_channel_is_refused() {
        // The stored kind-40 id is lowercase; the tag must equal it exactly.
        assert!(channel_write_rejection("CHAN", &ok(&["chan"]), None).is_some());
    }

    #[test]
    fn a_topic_outside_the_channel_or_unknown_is_refused() {
        for target in [
            Err(Missing),
            ok(&[]),
            ok(&["other"]),
            ok(&["chan", "other"]),
        ] {
            assert!(
                channel_write_rejection("chan", &ok(&["chan"]), Some(&target)).is_some(),
                "{target:?}"
            );
        }
    }
}

#[cfg(test)]
mod sealed_target_sql_tests {
    //! Review finding 1: resolving a reference by an original's inner id must
    //! match only real sealed envelopes (kind 42, well-formed sealed tag, zk
    //! tag, admin author), never a planted `sealed` tag.
    use super::SEALED_TARGET_SQL;
    use rusqlite::{params, Connection};

    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(crate::EVENTS_CREATE_SQL).unwrap();
        c.execute_batch(include_str!("../../migrations/0004_event_tags.sql"))
            .unwrap();
        let _ = c.execute_batch(crate::EVENT_TAGS_TIME_COLUMN_SQL);
        for s in crate::PROBE_BLIND_STMTS {
            c.execute_batch(s).unwrap();
        }
        c.execute_batch(
            "CREATE TABLE whitelist (pubkey TEXT PRIMARY KEY, is_admin INTEGER NOT NULL DEFAULT 0);
             INSERT INTO whitelist VALUES ('admin', 1), ('member', 0), ('demoted', 0);
             CREATE TABLE pubkey_aliases (old_pubkey TEXT PRIMARY KEY, new_pubkey TEXT NOT NULL);
             CREATE INDEX idx_pubkey_aliases_new ON pubkey_aliases(new_pubkey);
             INSERT INTO pubkey_aliases VALUES ('old-live', 'admin'), ('old-member', 'member');",
        )
        .unwrap();
        c
    }

    fn put(c: &Connection, id: &str, pubkey: &str, kind: i64, tags: serde_json::Value) {
        c.execute(
            "INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?1, ?2, 1, ?3, ?4, 'x', 'sig')",
            params![id, pubkey, kind, tags.to_string()],
        )
        .unwrap();
    }

    fn matches(c: &Connection, inner: &str) -> Vec<String> {
        matches_with(c, inner, "[]")
    }

    fn matches_with(c: &Connection, inner: &str, trusted: &str) -> Vec<String> {
        let mut s = c.prepare(SEALED_TARGET_SQL).unwrap();
        s.query_map([inner, trusted], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn only_a_real_admin_envelope_resolves_an_inner_id() {
        let c = db();
        let inner = "a".repeat(64);
        let env_tags = serde_json::json!([
            ["e", "chan", "", "root"],
            ["zk", "zone2", "1", "pk"],
            ["sealed", inner, "1"]
        ]);
        put(&c, "real", "admin", 42, env_tags.clone());
        // Planted: a kind-1 by a member, a kind-42 by a member, a kind-42 by
        // an admin without zk, and one with a malformed version.
        put(&c, "planted-k1", "member", 1, env_tags.clone());
        put(&c, "planted-member", "member", 42, env_tags);
        put(
            &c,
            "planted-nozk",
            "admin",
            42,
            serde_json::json!([["e", "evil", "", "root"], ["sealed", inner, "1"]]),
        );
        put(
            &c,
            "planted-ver",
            "admin",
            42,
            serde_json::json!([
                ["e", "evil", "", "root"],
                ["zk", "z", "1", "p"],
                ["sealed", inner, "v1"]
            ]),
        );
        assert_eq!(matches(&c, &inner), vec!["real".to_string()]);
        assert!(matches(&c, &"b".repeat(64)).is_empty());
    }

    fn env_for(inner: &str) -> serde_json::Value {
        serde_json::json!([
            ["e", "chan", "", "root"],
            ["zk", "zone2", "1", "pk"],
            ["sealed", inner, "1"]
        ])
    }

    #[test]
    fn an_alias_of_a_current_admin_and_a_listed_sealer_resolve_but_nobody_else() {
        let c = db();
        let inner = "c".repeat(64);
        put(&c, "by-alias", "old-live", 42, env_for(&inner));
        put(&c, "by-listed", "retired-archivist", 42, env_for(&inner));
        put(&c, "by-demoted", "demoted", 42, env_for(&inner));
        put(&c, "by-member-alias", "old-member", 42, env_for(&inner));
        put(&c, "by-stranger", "stranger", 42, env_for(&inner));
        // No operator list: only the alias of a CURRENT admin joins the admin.
        assert_eq!(matches(&c, &inner), vec!["by-alias".to_string()]);
        // Listed in TRUSTED_SEALERS: the retired sealer resolves too.
        let mut got = matches_with(&c, &inner, r#"["retired-archivist"]"#);
        got.sort();
        assert_eq!(got, vec!["by-alias".to_string(), "by-listed".to_string()]);
        // An alias whose successor is not an admin never vouches, and a
        // demoted or unknown key is not trusted unless listed.
        assert!(!matches_with(&c, &inner, r#"["x"]"#).contains(&"by-member-alias".to_string()));
        assert!(!matches_with(&c, &inner, r#"["x"]"#).contains(&"by-demoted".to_string()));
        // The shape rules still apply to a trusted sealer.
        put(
            &c,
            "alias-nozk",
            "old-live",
            42,
            serde_json::json!([["e", "evil", "", "root"], ["sealed", "d".repeat(64), "1"]]),
        );
        assert!(matches(&c, &"d".repeat(64)).is_empty());
        put(&c, "alias-k1", "old-live", 1, env_for(&"e".repeat(64)));
        assert!(matches(&c, &"e".repeat(64)).is_empty());
    }

    #[test]
    fn the_alias_lookup_uses_the_successor_index() {
        let c = db();
        let mut s = c
            .prepare(
                "EXPLAIN QUERY PLAN SELECT a.old_pubkey FROM pubkey_aliases a \
                 WHERE a.new_pubkey IN (SELECT pubkey FROM whitelist WHERE is_admin = 1)",
            )
            .unwrap();
        let plan: Vec<String> = s
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            plan.join(" ").contains("idx_pubkey_aliases_new"),
            "{plan:?}"
        );
    }

    #[test]
    fn trusted_sealers_parse_strictly() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let raw = format!("{a}, {b} {a} nothex, {}", "c".repeat(63));
        assert_eq!(super::parse_trusted_sealers(&raw), vec![a, "b".repeat(64)]);
        assert!(super::parse_trusted_sealers("").is_empty());
        let many = (0..40)
            .map(|i| format!("{i:064x}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            super::parse_trusted_sealers(&many).len(),
            super::MAX_TRUSTED_SEALERS
        );
    }
}

#[cfg(test)]
mod channel_pin_gate_tests {
    //! ADR-2037: a channel pinned to a zone in `ZONE_CONFIG` is read-gated by
    //! that zone, whatever its `channel_zones` row says and whether or not D1
    //! answers. Every read path (REQ, COUNT, live broadcast, push) decides
    //! through `channel_read_decision_for` on the `cached_channel_zone`
    //! answer, which these tests reproduce with a stubbed D1.
    use super::*;
    use crate::trust::{resolve_channel_zone, ZoneLookupError};
    use crate::zone_config::ZoneConfig;

    const PINNED: &str = "5555555555555555555555555555555555555555555555555555555555555555";

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// "members" read the zone the channel is bound to in D1; "staff" is a
    /// hidden, encrypted zone that pins the channel.
    fn zones() -> ZoneConfig {
        ZoneConfig::from_json(&format!(
            r#"[{{"id":"open","required_cohorts":["members"],"visibility":"locked","encrypted":true}},
                {{"id":"staff","required_cohorts":["staff"],"visibility":"hidden","encrypted":true,
                  "channels":["{PINNED}"]}}]"#
        ))
        .with_encryption(true)
    }

    fn viewer(cohorts: &[&str], authed: bool, admin: bool) -> ViewerContext {
        ViewerContext {
            session_pubkey: authed.then(|| "s".repeat(64)),
            access_pubkey: authed.then(|| "s".repeat(64)),
            is_admin: admin,
            viewer_cohorts: cohorts.iter().map(|c| c.to_string()).collect(),
            viewer_is_admin: admin,
            recipient_keys: vec![],
            reads_reports: Default::default(),
        }
    }

    /// The zone a gate sees for `PINNED` when D1 answers `d1`.
    fn zone_seen(
        zones: &ZoneConfig,
        d1: Result<Option<String>, ZoneLookupError>,
    ) -> Result<Option<String>, ZoneLookupError> {
        block_on(resolve_channel_zone(zones, PINNED, || {
            std::future::ready(d1)
        }))
    }

    fn delivered(
        kind: u64,
        zone: &Result<Option<String>, ZoneLookupError>,
        ctx: &ViewerContext,
    ) -> bool {
        matches!(
            channel_read_decision_for(kind, zone, &zones(), ctx),
            ReadDecision::Deliver
        )
    }

    #[test]
    fn a_pinned_channel_is_read_by_admins_and_pinned_zone_members_only() {
        let zones = zones();
        // D1 still binds the channel to "open", or has no row, or is down.
        for d1 in [Ok(Some("open".to_string())), Ok(None), Err(ZoneLookupError)] {
            let zone = zone_seen(&zones, d1);
            assert_eq!(zone, Ok(Some("staff".to_string())));
            for kind in [40, 41, 42] {
                assert!(
                    delivered(kind, &zone, &viewer(&[], true, true)),
                    "admin, kind {kind}"
                );
                assert!(
                    delivered(kind, &zone, &viewer(&["staff"], true, false)),
                    "staff, kind {kind}"
                );
                // A member of the zone the channel used to be in: nothing, not
                // even the definition (the pinned zone is hidden).
                assert!(
                    !delivered(kind, &zone, &viewer(&["members"], true, false)),
                    "member, kind {kind}"
                );
                assert!(
                    !delivered(kind, &zone, &viewer(&[], false, false)),
                    "anonymous, kind {kind}"
                );
            }
        }
    }

    #[test]
    fn without_the_pin_the_same_channel_follows_its_d1_row() {
        // Behaviour neutrality: drop `channels` and the members read again.
        let unpinned = ZoneConfig::from_json(
            r#"[{"id":"open","required_cohorts":["members"],"visibility":"locked","encrypted":true},
                {"id":"staff","required_cohorts":["staff"],"visibility":"hidden","encrypted":true}]"#,
        )
        .with_encryption(true);
        let zone = block_on(resolve_channel_zone(&unpinned, PINNED, || {
            std::future::ready(Ok(Some("open".to_string())))
        }));
        assert_eq!(zone, Ok(Some("open".to_string())));
        assert!(matches!(
            channel_read_decision_for(42, &zone, &unpinned, &viewer(&["members"], true, false)),
            ReadDecision::Deliver
        ));
    }

    #[test]
    fn writes_into_a_pinned_channel_follow_the_pinned_zone() {
        let zones = zones();
        let zone = zone_for_write(zone_seen(&zones, Ok(Some("open".to_string()))));
        assert_eq!(zone, Ok(Some("staff".to_string())));
        let zone = zone.unwrap().unwrap();
        assert!(!zones.cohorts_can_write(&zone, &["members".to_string()]));
        assert!(zones.cohorts_can_write(&zone, &["staff".to_string()]));
        // A double pin makes the zone unknown: the write is refused.
        let doubled = ZoneConfig::from_json(&format!(
            r#"[{{"id":"a","required_cohorts":["a"],"channels":["{PINNED}"]}},
                {{"id":"b","required_cohorts":["b"],"channels":["{PINNED}"]}}]"#
        ));
        assert!(zone_for_write(zone_seen(&doubled, Ok(None))).is_err());
    }

    #[test]
    fn a_double_pin_withholds_the_channel_from_everyone() {
        let doubled = ZoneConfig::from_json(&format!(
            r#"[{{"id":"a","required_cohorts":["a"],"channels":["{PINNED}"]}},
                {{"id":"b","required_cohorts":["b"],"channels":["{PINNED}"]}}]"#
        ));
        let zone = zone_seen(&doubled, Ok(None));
        for ctx in [viewer(&["a"], true, false), viewer(&[], true, true)] {
            assert!(matches!(
                channel_read_decision_for(42, &zone, &doubled, &ctx),
                ReadDecision::Withhold
            ));
        }
    }

    // -- Review fixes: metadata, edits, comments, locked target zones -----------

    #[test]
    fn channel_metadata_needs_write_access_to_the_resolved_zone() {
        let zones = zones();
        // Pinned channel: an old-zone member (even the creator at TL2/TL3)
        // may not rename it, set its picture or post pin control events.
        let zone = zone_for_write(zone_seen(&zones, Ok(Some("open".to_string()))));
        let member_may = zones.cohorts_can_write("staff", &["members".to_string()]);
        assert_eq!(
            channel_metadata_zone_rejection(&zone, member_may),
            Some("zone access denied")
        );
        let staff_may = zones.cohorts_can_write("staff", &["staff".to_string()]);
        assert_eq!(channel_metadata_zone_rejection(&zone, staff_may), None);
        // A lookup that could not be answered refuses.
        assert!(channel_metadata_zone_rejection(&Err("error: zone lookup failed"), true).is_some());
        // An unscoped channel stays gated by trust level alone.
        assert_eq!(channel_metadata_zone_rejection(&Ok(None), false), None);
    }

    #[test]
    fn an_edit_must_target_a_message_in_its_own_channel() {
        assert_eq!(
            edit_target_rejection(PINNED, &Ok(vec![PINNED.to_string()])),
            None
        );
        // A legacy target whose root tag is upper-case is still this channel.
        assert_eq!(
            edit_target_rejection(PINNED, &Ok(vec![PINNED.to_uppercase()])),
            None
        );
        for bad in [
            Ok(vec!["other".to_string()]),
            Ok(vec![]),
            Err(TargetLookupError::Missing),
        ] {
            assert_eq!(
                edit_target_rejection(PINNED, &bad),
                Some("invalid: edit target is not a message in this channel"),
                "{bad:?}"
            );
        }
        // D1 down: retryable, not "invalid".
        assert_eq!(
            edit_target_rejection(PINNED, &Err(TargetLookupError::Unavailable)),
            Some("error: edit target lookup failed, try again")
        );
        assert!(
            edit_target_rejection(PINNED, &Ok(vec![PINNED.to_string(), "other".to_string()]))
                .is_some()
        );
        let edit = NostrEvent {
            id: "x".into(),
            pubkey: "p".into(),
            created_at: 1,
            kind: 42,
            tags: vec![
                vec!["e".into(), "chan".into(), "".into(), "root".into()],
                vec!["e".into(), "ABCD".into(), "".into(), "edit".into()],
            ],
            content: String::new(),
            sig: String::new(),
        };
        assert_eq!(edit_target_of(&edit).as_deref(), Some("abcd"));
    }

    #[test]
    fn a_comment_on_a_pinned_message_under_another_zone_key_is_refused() {
        let zk = |zone: &str| {
            vec![
                vec!["e".to_string(), "target".into()],
                vec!["zk".to_string(), zone.into(), "1".into(), "ab".repeat(32)],
            ]
        };
        let pinned = vec!["staff".to_string()];
        assert!(pinned_foreign_zk(&pinned, &zk("open")));
        assert!(!pinned_foreign_zk(&pinned, &zk("staff")));
        // No pinned target: nothing changes.
        assert!(!pinned_foreign_zk(&[], &zk("open")));
    }

    /// The pinned zone is `locked` rather than `hidden`: definitions and
    /// metadata stay visible to everyone (the tile renders), content does not.
    fn locked_zones() -> ZoneConfig {
        ZoneConfig::from_json(&format!(
            r#"[{{"id":"open","required_cohorts":["members"],"visibility":"locked","encrypted":true}},
                {{"id":"staff","required_cohorts":["staff"],"visibility":"locked","encrypted":true,
                  "channels":["{PINNED}"]}}]"#
        ))
        .with_encryption(true)
    }

    #[test]
    fn a_channel_pinned_to_a_locked_zone_exposes_its_definition_not_its_posts() {
        let zones = locked_zones();
        let zone = block_on(resolve_channel_zone(&zones, PINNED, || {
            std::future::ready(Ok(Some("open".to_string())))
        }));
        assert_eq!(zone, Ok(Some("staff".to_string())));
        let decide = |kind, ctx: &ViewerContext| {
            matches!(
                channel_read_decision_for(kind, &zone, &zones, ctx),
                ReadDecision::Deliver
            )
        };
        for ctx in [viewer(&["members"], true, false), viewer(&[], false, false)] {
            // kind-40 and kind-41 (name, about, picture, creator, raw
            // section tag, rename history) are served to non-members.
            assert!(decide(40, &ctx));
            assert!(decide(41, &ctx));
            assert!(!decide(42, &ctx));
        }
        for ctx in [viewer(&["staff"], true, false), viewer(&[], true, true)] {
            for kind in [40, 41, 42] {
                assert!(decide(kind, &ctx));
            }
        }
    }

    #[test]
    fn a_kind_41_channel_lookup_failure_is_retryable() {
        assert_eq!(channel_known_rejection(&Ok(())), None);
        assert_eq!(
            channel_known_rejection(&Err(TargetLookupError::Missing)),
            Some("invalid: channel is not a known channel")
        );
        assert_eq!(
            channel_known_rejection(&Err(TargetLookupError::Unavailable)),
            Some("error: channel lookup failed, try again")
        );
    }
}

#[cfg(test)]
mod size_limit_tests {
    use super::*;
    use crate::nip11::{MAX_CONTENT_LENGTH, MAX_MESSAGE_LENGTH, MAX_TAGS_SIZE};

    fn ev(content: String, tags: Vec<Vec<String>>) -> NostrEvent {
        NostrEvent {
            id: "a".repeat(64),
            pubkey: "b".repeat(64),
            created_at: 1_700_000_000,
            kind: 42,
            tags,
            content,
            sig: "c".repeat(128),
        }
    }

    #[test]
    fn a_frame_is_refused_only_past_the_advertised_length() {
        assert!(!frame_too_long(0));
        assert!(!frame_too_long(MAX_MESSAGE_LENGTH));
        assert!(frame_too_long(MAX_MESSAGE_LENGTH + 1));
    }

    #[test]
    fn tags_size_is_the_stored_column() {
        let e = ev("hello".into(), vec![vec!["e".into(), "x".repeat(64)]]);
        assert_eq!(tags_size(&e), serde_json::to_string(&e.tags).unwrap().len());
        assert_eq!(tags_size(&ev(String::new(), vec![])), 2);
    }

    /// Content is not part of this limit: a post at the full content length
    /// with ordinary tags is as acceptable as it was before.
    #[test]
    fn a_full_length_post_with_ordinary_tags_is_accepted() {
        let e = ev(
            "x".repeat(MAX_CONTENT_LENGTH),
            vec![
                vec!["e".into(), "1".repeat(64), String::new(), "root".into()],
                vec!["e".into(), "3".repeat(64), String::new(), "reply".into()],
                vec!["p".into(), "2".repeat(64)],
            ],
        );
        assert!(!tags_too_large(&e));
    }

    /// The gap this closes: every value is within the 1 KiB per-value limit
    /// and there is one tag, yet many values in it made a row of any size.
    #[test]
    fn many_values_in_one_tag_are_refused() {
        let mut tag = vec!["e".to_string(), "1".repeat(64)];
        tag.extend(std::iter::repeat_n("y".repeat(1024), 20));
        let e = ev("hi".into(), vec![tag]);
        assert!(e.tags.len() < MAX_TAG_COUNT);
        assert!(e.tags[0].iter().all(|v| v.len() <= MAX_TAG_VALUE_SIZE));
        assert!(tags_too_large(&e));
    }

    /// 200 mentions is far more than any stored event carries and still fits;
    /// the full legal count of tags does not.
    #[test]
    fn a_long_mention_list_fits_and_the_maximum_tag_count_does_not() {
        let p_tags = |n: usize| -> Vec<Vec<String>> {
            (0..n)
                .map(|_| vec!["p".to_string(), "1".repeat(64)])
                .collect()
        };
        assert!(!tags_too_large(&ev(String::new(), p_tags(200))));
        assert!(tags_too_large(&ev(String::new(), p_tags(MAX_TAG_COUNT))));
    }

    #[test]
    fn a_channel_message_names_at_most_so_many_events() {
        let names = |n: usize| {
            let mut tags = vec![vec!["e".to_string(), "1".repeat(64)]; n];
            tags.extend(vec![vec!["p".to_string(), "2".repeat(64)]; 40]);
            ev(String::new(), tags)
        };
        assert!(!names_too_many(&names(3)), "what the clients write");
        assert!(!names_too_many(&names(MAX_EVENTS_NAMED)));
        assert!(names_too_many(&names(MAX_EVENTS_NAMED + 1)));
        // Short ones count too, and other kinds are not concerned.
        let short = vec![vec!["e".to_string()]; MAX_EVENTS_NAMED + 1];
        assert!(names_too_many(&ev(String::new(), short)));
        let mut deletion = names(MAX_EVENTS_NAMED + 1);
        deletion.kind = 5;
        assert!(!names_too_many(&deletion));
        assert!(NAMES_TOO_MANY.contains(&MAX_EVENTS_NAMED.to_string()));
    }

    #[test]
    fn the_limit_is_exact() {
        // `[["<n bytes>"]]` is n + 6 bytes.
        let at = ev(String::new(), vec![vec!["x".repeat(MAX_TAGS_SIZE - 6)]]);
        assert_eq!(tags_size(&at), MAX_TAGS_SIZE);
        assert!(!tags_too_large(&at));
        let over = ev(String::new(), vec![vec!["x".repeat(MAX_TAGS_SIZE - 5)]]);
        assert!(tags_too_large(&over));
    }

    /// The largest acceptable event must fit in one frame once wrapped as
    /// `["EVENT", {...}]`, or the limits would contradict each other.
    #[test]
    fn the_largest_event_fits_in_a_frame() {
        let e = ev(
            "x".repeat(MAX_CONTENT_LENGTH),
            vec![vec!["x".repeat(MAX_TAGS_SIZE - 6)]],
        );
        assert!(!tags_too_large(&e));
        let frame = serde_json::to_string(&serde_json::json!(["EVENT", e])).unwrap();
        assert!(!frame_too_long(frame.len()));
    }
}
