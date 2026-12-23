//! NIP-11 Relay Information Document.
//!
//! Returns a JSON document describing relay capabilities, limits, and retention
//! policies per <https://github.com/nostr-protocol/nips/blob/master/11.md>.

use nostr_bbs_core::governance::{
    RiskTier, CONTRACT_REVISION, CONTRACT_VERSION, KIND_ACTION_REQUEST, KIND_ACTION_RESPONSE,
    KIND_PANEL_DEFINITION, KIND_PANEL_RETIRED, KIND_PANEL_STATE, KIND_PANEL_UPDATE,
};
use serde_json::json;
use worker::Env;

/// NIPs advertised in the NIP-11 document. 29 is deliberately absent: the relay
/// only gates NIP-29 admin kinds and implements no group semantics
/// (ADR-2029 room dialect is a-scoped, not h-scoped).
const SUPPORTED_NIPS: [u32; 13] = [1, 9, 11, 16, 33, 40, 42, 45, 50, 56, 59, 65, 98];

/// Default escalation tier when `ESCALATION_DEFAULT_TIER` is unset (REC-6).
const DEFAULT_ESCALATION_TIER: &str = "medium";
/// Default authority posture when `ESCALATION_DEFAULT_POSTURE` is unset (REC-6).
const DEFAULT_ESCALATION_POSTURE: &str = "escalate_to_human";

/// Forum-side projection of the agent authority-boundary default (REC-6 share,
/// WP-9). REC-6's authoritative schema is owned by agentbox; this relay reflects
/// the shipped forum default so a NIP-11-reading agent can discover the boundary
/// posture the surface currently assumes. It is a SCAFFOLD and labelled as such:
/// `status` is `scaffolded` and `schema_owner` names agentbox, so a reader does
/// not mistake it for the finalised authority model. When agentbox's REC-6
/// schema lands, this field shape aligns to it (ADR-106 Decision 4 consequence;
/// PRD WP-9).
///
/// `default_escalation_tier` is the [`RiskTier`] at (or above) which an agent
/// action requires a human decision rather than acting autonomously. The shipped
/// forum default escalates at `medium` and above — only `low` acts autonomously,
/// which is exactly the tier the member surface suppresses
/// ([`RiskTier::is_member_suppressed`]), so the projected default and the
/// enforced view filter stay consistent. An unrecognised configured tier is
/// normalised through [`RiskTier::parse`] so the relay can never advertise a tier
/// the forum does not model.
pub(crate) fn escalation_defaults_block(default_tier: &str, posture: &str) -> serde_json::Value {
    let tier = RiskTier::parse(default_tier).as_str();
    let risk_tiers: Vec<&'static str> = [
        RiskTier::Low,
        RiskTier::Medium,
        RiskTier::High,
        RiskTier::Critical,
    ]
    .iter()
    .map(|t| t.as_str())
    .collect();
    json!({
        "status": "scaffolded",
        "schema_owner": "agentbox:REC-6",
        "registry_gated": true,
        "default_escalation_tier": tier,
        "autonomous_below_default": true,
        "default_posture": posture,
        "risk_tiers": risk_tiers,
        "note": "Forum-side reflection of the agent authority-boundary default. \
                 The authoritative escalation-default schema is owned by agentbox \
                 (REC-6); until it lands this projects the shipped forum default \
                 (escalate at or above the default tier; only 'low' acts \
                 autonomously). When REC-6 promotes this to a governance event \
                 kind it is gated identically to kinds 31400-31405 via the \
                 agent_registry.",
    })
}

/// ADR-2024's rollout mode as the relay runs it (`GOVERNANCE_PANEL_BINDING`,
/// parsed by the same [`crate::relay_do::panel_binding_mode_var`]), with the
/// tiers at which a human decision must carry a rationale (FR2.2,
/// `governance::check_rationale`). Clients read it to preview a case's tier
/// with the rule the relay stores (`enforce` makes the advertised default a
/// floor) and to ask for a rationale where the relay will require one.
pub(crate) fn panel_binding_block(raw_mode: Option<&str>) -> serde_json::Value {
    json!({
        "mode": crate::relay_do::panel_binding_mode_var(raw_mode).as_str(),
        "rationale_tiers": [RiskTier::High.as_str(), RiskTier::Critical.as_str()],
    })
}

/// The governance protocol the relay speaks: its kinds, and who may publish them.
pub(crate) fn agent_control_surface_block() -> serde_json::Value {
    json!({
        "enabled": true,
        "registry_gated": true,
        "contract_version": CONTRACT_VERSION,
        "contract_revision": CONTRACT_REVISION,
        "panel_definition_kind": KIND_PANEL_DEFINITION,
        "panel_state_kind": KIND_PANEL_STATE,
        "action_request_kind": KIND_ACTION_REQUEST,
        "action_response_kind": KIND_ACTION_RESPONSE,
        "panel_update_kind": KIND_PANEL_UPDATE,
        "panel_retired_kind": KIND_PANEL_RETIRED,
        "agent_auth": "nip98",
        "agent_identity": "did:nostr",
    })
}

/// The per-agent case-id namespace mode as the relay runs it
/// (`GOVERNANCE_CASE_NAMESPACE`, parsed by the same
/// [`crate::relay_do::case_namespace_mode_var`]), with the reasons a publisher
/// is refused under `enforce`. An agent reads it to know whether a request
/// outside its assigned prefix (or from an agent with none) will be refused or
/// only logged.
pub(crate) fn case_namespace_block(raw_mode: Option<&str>) -> serde_json::Value {
    json!({
        "mode": crate::relay_do::case_namespace_mode_var(raw_mode).as_str(),
        "refusals": [
            nostr_bbs_core::governance::CASE_ID_OUTSIDE_AGENT_NAMESPACE,
            nostr_bbs_core::governance::AGENT_CASE_PREFIX_UNASSIGNED,
        ],
    })
}

/// One NIP-11 retention rule: a set of event kinds and how long they are kept.
///
/// This is the SINGLE SOURCE OF TRUTH shared by the advertised NIP-11
/// `retention` document (built in [`relay_info`]) and the cron DELETE sweep
/// ([`crate::cron::sweep_retention`]). Because both read the same
/// [`RETENTION_POLICY`], the relay can only advertise a window it actually
/// enforces — the two can never drift.
pub(crate) struct RetentionRule {
    pub kinds: RetentionKinds,
    /// Retention window in seconds. `None` = retained indefinitely (never swept).
    pub time: Option<i64>,
}

/// The set of event kinds a [`RetentionRule`] applies to.
pub(crate) enum RetentionKinds {
    /// Explicit kind numbers, e.g. `[1]` or `[0, 3]`.
    List(&'static [u64]),
    /// Inclusive kind range, serialised in NIP-11's nested-pair form
    /// (`[[lo, hi]]`).
    Range(u64, u64),
}

impl RetentionKinds {
    /// The NIP-11 JSON form of the `kinds` field for this rule.
    fn to_json(&self) -> serde_json::Value {
        match self {
            RetentionKinds::List(ks) => json!(ks),
            RetentionKinds::Range(lo, hi) => json!([[lo, hi]]),
        }
    }
}

/// Canonical per-kind retention policy. Drives BOTH the NIP-11 document and the
/// cron retention sweep. Kinds with `time: None` are retained forever.
pub(crate) const RETENTION_POLICY: &[RetentionRule] = &[
    RetentionRule {
        kinds: RetentionKinds::List(&[0]),
        time: None,
    },
    RetentionRule {
        kinds: RetentionKinds::List(&[3]),
        time: None,
    },
    RetentionRule {
        kinds: RetentionKinds::List(&[1]),
        time: Some(7_776_000),
    },
    RetentionRule {
        kinds: RetentionKinds::List(&[7]),
        time: Some(2_592_000),
    },
    RetentionRule {
        kinds: RetentionKinds::List(&[9024]),
        time: Some(86_400),
    },
    RetentionRule {
        kinds: RetentionKinds::Range(10_000, 19_999),
        time: None,
    },
    RetentionRule {
        kinds: RetentionKinds::Range(30_000, 39_999),
        time: None,
    },
];

/// Build the NIP-11 relay information JSON value.
///
/// The relay name is taken from the `RELAY_NAME` env var (falling back to
/// "nostr-bbs Relay"). The pubkey and contact fields are left empty since
/// admin status is now dynamic (stored in D1).
pub fn relay_info(env: &Env) -> serde_json::Value {
    let relay_name = env
        .var("RELAY_NAME")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| "nostr-bbs Relay".to_string());

    let admin_pubkey = String::new();
    let contact = String::new();

    // REC-6 (WP-9): the default authority-boundary posture, sourced from config
    // so an operator sets it without a code change. Falls back to a conservative
    // default (escalate at/above medium; only `low` is autonomous).
    let escalation_default_tier = env
        .var("ESCALATION_DEFAULT_TIER")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| DEFAULT_ESCALATION_TIER.to_string());
    let escalation_posture = env
        .var("ESCALATION_DEFAULT_POSTURE")
        .map(|v| v.to_string())
        .unwrap_or_else(|_| DEFAULT_ESCALATION_POSTURE.to_string());

    // PRD-010 G4: the advertised `auth_required` must reflect the mode the
    // handlers actually enforce. Sourced from the SAME `parse_auth_mode` the
    // Durable Object uses, so the NIP-11 claim can never drift from behaviour.
    let auth_mode = crate::relay_do::parse_auth_mode(
        env.var("AUTH_MODE").ok().map(|v| v.to_string()).as_deref(),
    );
    let nip42_enforced = auth_mode == crate::relay_do::AuthMode::Nip42;
    let write_mode_label = if nip42_enforced { "nip42" } else { "allowlist" };
    let (write_model, write_auth_method, write_rejection) = if nip42_enforced {
        (
            "nip42+allowlist",
            "nip42",
            "auth-required: NIP-42 AUTH required to publish",
        )
    } else {
        ("whitelist", "whitelist", "blocked: pubkey not whitelisted")
    };

    // Built from the shared `RETENTION_POLICY` so the advertised windows and the
    // cron sweep (`crate::cron::sweep_retention`) can never diverge.
    let retention: Vec<serde_json::Value> = RETENTION_POLICY
        .iter()
        .map(|r| {
            json!({
                "kinds": r.kinds.to_json(),
                "time": match r.time {
                    Some(secs) => json!(secs),
                    None => serde_json::Value::Null,
                },
            })
        })
        .collect();

    let mut info = json!({
        "name": relay_name,
        "description": "Private whitelist-only Nostr relay (nostr-bbs).",
        "pubkey": admin_pubkey,
        "contact": contact,
        // NIP-56 (kind-1984 reports) is enforced relay-side: trust-gated
        // submission, report projection, and auto-hide moderation all run in
        // `nip_handlers`. It was previously implemented but unadvertised; add
        // it so the info document accurately reflects relay capability.
        //
        // NIP-17 (private direct messages) is NOT advertised. The relay
        // accepts and recipient-gates kind-1059 gift wraps (NIP-59), but
        // NIP-17 additionally requires inbox routing: kind-14 chat messages
        // delivered to the recipient's declared DM relays (kind-10050). No
        // such inbox routing exists here, so advertising NIP-17 would
        // overstate capability — only the NIP-59 transport is implemented.
        // NIP-90 (DVM) is likewise NOT advertised: the `nip90` module was
        // removed in the R4 sweep (ADR-103 §2.3) and no DVM kinds are handled,
        // so listing 90 would be a phantom capability claim.
        "supported_nips": SUPPORTED_NIPS,
        "software": "https://github.com/DreamLab-AI/nostr-rust-forum",
        "version": env!("CARGO_PKG_VERSION"),
        "limitation": {
            "max_message_length": MAX_MESSAGE_LENGTH,
            "max_content_length": MAX_CONTENT_LENGTH,
            "max_event_tags": 2000,
            "max_subscriptions": nostr_bbs_core::event::MAX_SUBSCRIPTIONS_PER_CONNECTION,
            "max_filters": 10,
            "max_limit": 1000,
            "max_subid_length": 64,
            // PRD-010 G4 (truthful relay-info): in the default `nip42` mode the
            // relay forces a NIP-42 AUTH round-trip before ANY write and gates
            // the protected-read kinds {4,13,14,1059,30910-30916} — so
            // `auth_required` is true. The pubkey allowlist still applies, but
            // now as AUTHORISATION on the authenticated identity (a member who
            // authenticates yet is not allowlisted is rejected `restricted:`).
            // Under the `AUTH_MODE=allowlist` escape hatch the legacy model
            // stands (challenge advertised but not write-forcing) and this is
            // false. The `nostr_bbs.write_policy` block describes the exact model.
            "auth_required": nip42_enforced,
            "payment_required": false,
            "restricted_writes": true,
        },
        // Enforced by `crate::cron::sweep_retention`; sourced from
        // `RETENTION_POLICY` above so the advertised policy is the swept policy.
        "retention": retention,
        // nostr-bbs kit namespaced extension: the Agent Control Surface Protocol.
        // This relay gates governance kinds 31400-31405 behind the
        // `agent_registry` table (only registered `did:nostr` agent pubkeys may
        // publish PanelDefinition/ActionRequest/etc.; humans respond via 31403).
        // A NIP-11-reading agent uses this block to discover that the relay
        // speaks the mesh governance protocol and which kinds it enforces.
        // Kind numbers are sourced from the canonical `governance` constants to
        // prevent drift. Namespaced under `nostr_bbs` so it never collides with
        // standard NIP-11 fields.
        "nostr_bbs": {
            // Make the write model explicit. Standard NIP-11 only has the
            // boolean `restricted_writes`; this block says *how* writes are
            // restricted. PRD-010 G4: in `nip42` mode a completed AUTH session
            // is required BEFORE an EVENT is accepted (`nip42_required_for_write`
            // true), and the allowlist is then the authorisation layer. In the
            // `allowlist` escape-hatch mode the EVENT's own signed pubkey proves
            // identity and admission is decided against the allowlist alone.
            "write_policy": {
                "mode": write_mode_label,
                "model": write_model,
                "auth_method": write_auth_method,
                "nip42_challenge_sent": true,
                "nip42_required_for_write": nip42_enforced,
                "protected_read_kinds": crate::relay_do::PROTECTED_READ_KINDS,
                "rejection_message": write_rejection,
            },
            "agent_control_surface": agent_control_surface_block(),
            // ADR-2038: the `SECTION-STATS` request (one section's topics
            // with last activity and reply counts). Clients send it only to a
            // relay that advertises it here, so an old relay never sees an
            // unknown verb.
            "topic_groups": {"verb":"TOPIC-GROUPS","version":1,"max_roots":8},
            "section_visitors": {"verb":"SECTION-VISITORS","version":1,"window_secs":1800},
            "section_stats": crate::relay_do::section_stats_advert(),
            // ADR-2039: the `TOPIC-PAGE` request (one numbered page of one
            // topic's posts). Advertised for the same reason: clients send
            // it only to a relay that lists it here.
            "topic_page": crate::relay_do::topic_page_advert(),
            // REC-6 share (WP-9): forum-side reflection of the agentbox
            // authority-boundary default. Scaffolded and schema-owned by
            // agentbox — see `escalation_defaults_block`.
            "escalation_defaults": escalation_defaults_block(
                &escalation_default_tier,
                &escalation_posture,
            ),
            // ADR-2024: which tier rule the relay stores (`warn`: legacy;
            // `enforce`: the advertised default is a floor). See
            // `panel_binding_block`.
            "panel_binding": panel_binding_block(
                env.var(crate::relay_do::GOVERNANCE_PANEL_BINDING_VAR)
                    .ok()
                    .map(|v| v.to_string())
                    .as_deref(),
            ),
            // ADR-2024 option 2: whether a 31402 outside its author's
            // case-id prefix is refused (`enforce`) or only logged (`warn`).
            // See `case_namespace_block`.
            "case_namespace": case_namespace_block(
                env.var(crate::relay_do::GOVERNANCE_CASE_NAMESPACE_VAR)
                    .ok()
                    .map(|v| v.to_string())
                    .as_deref(),
            ),
        },
    });

    // ADR-2028 decision 4: serve the zone-to-group binding. Only with the flag
    // on, so the document is byte-identical to before when it is off.
    if crate::zone_groups::zone_groups_enabled_var(
        env.var(crate::zone_groups::ZONE_GROUPS_ENABLED_VAR)
            .ok()
            .map(|v| v.to_string())
            .as_deref(),
    ) {
        info["nostr_bbs"]["zone_groups"] =
            crate::zone_config::ZoneConfig::load(env).zone_groups_block();
    }
    info
}

/// Largest WebSocket frame the relay reads, in bytes (NIP-11
/// `max_message_length`). A longer frame is refused before it is parsed.
///
/// It is above [`MAX_CONTENT_LENGTH`] plus [`MAX_TAGS_SIZE`] so that a
/// full-size event fits, and so that a large `REQ` (many authors or ids) is
/// not refused. The content limit counts decoded bytes and the frame carries
/// escaped ones, so content near the limit that is mostly quotes, backslashes
/// or newlines can still be refused here; base64 payloads never escape.
pub(crate) const MAX_MESSAGE_LENGTH: usize = 128 * 1024;

/// Largest event content the relay stores, in bytes (NIP-11
/// `max_content_length`).
pub(crate) const MAX_CONTENT_LENGTH: usize = 64 * 1024;

/// Largest tag set the relay stores, in bytes, serialised as the `tags`
/// column holds it. With [`MAX_CONTENT_LENGTH`] this bounds a stored row,
/// which is what every later read pays for. The largest tag set on the live
/// relay when this was set was 484 bytes.
pub(crate) const MAX_TAGS_SIZE: usize = 16 * 1024;

// The largest acceptable event fits in one frame, with room for its envelope.
const _: () = assert!(MAX_MESSAGE_LENGTH > MAX_CONTENT_LENGTH + MAX_TAGS_SIZE + 1024);

#[cfg(test)]
mod tests {
    use super::*;

    /// The advert names the limits the relay enforces, not separate numbers.
    #[test]
    fn the_size_limits_are_the_enforced_ones() {
        assert_eq!(MAX_MESSAGE_LENGTH, 131_072);
        assert_eq!(MAX_CONTENT_LENGTH, 65_536);
    }

    /// A consumer can tell which refusals to expect from a running relay: the
    /// revision is the one the contract's own manifest states.
    #[test]
    fn the_document_names_the_governance_contract_revision() {
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/governance/v1/manifest.json"
        ))
        .unwrap();
        let block = agent_control_surface_block();
        assert!(manifest["revision"].is_string());
        assert_eq!(block["contract_revision"], manifest["revision"]);
        assert_eq!(block["contract_version"], manifest["version"]);
    }

    #[test]
    fn nip_29_is_not_advertised() {
        assert!(!SUPPORTED_NIPS.contains(&29));
        assert!(SUPPORTED_NIPS.contains(&42));
    }

    #[test]
    fn escalation_block_reflects_config_and_lists_all_risk_tiers() {
        let block = escalation_defaults_block("high", "escalate_to_human");
        assert_eq!(block["status"], "scaffolded");
        assert_eq!(block["schema_owner"], "agentbox:REC-6");
        assert_eq!(block["registry_gated"], true);
        assert_eq!(block["default_escalation_tier"], "high");
        assert_eq!(block["default_posture"], "escalate_to_human");
        let tiers = block["risk_tiers"].as_array().expect("risk_tiers array");
        assert_eq!(tiers.len(), 4);
        assert_eq!(tiers[0], "low");
        assert_eq!(tiers[3], "critical");
    }

    /// ADR-2024: clients preview a case's tier, and the kanban card decides
    /// whether to ask for a rationale, from this block, so it must publish
    /// the mode the relay actually runs, parsed by the same function.
    #[test]
    fn panel_binding_block_publishes_the_mode_the_relay_runs() {
        assert_eq!(panel_binding_block(None)["mode"], "warn");
        assert_eq!(panel_binding_block(Some(""))["mode"], "warn");
        assert_eq!(panel_binding_block(Some("warn"))["mode"], "warn");
        assert_eq!(panel_binding_block(Some(" Enforce "))["mode"], "enforce");
        assert_eq!(panel_binding_block(Some("bogus"))["mode"], "warn");
        // A client reads `mode` and the tiers a decision needs a rationale at.
        let block = panel_binding_block(Some("enforce"));
        assert_eq!(
            block["rationale_tiers"],
            serde_json::json!(["high", "critical"])
        );
    }

    /// ADR-2024 option 2: an agent reads whether the relay refuses a request
    /// outside its case-id prefix from this block, so it must publish the
    /// mode the relay runs, parsed by the same function.
    #[test]
    fn case_namespace_block_publishes_the_mode_the_relay_runs() {
        assert_eq!(case_namespace_block(None)["mode"], "warn");
        assert_eq!(case_namespace_block(Some(""))["mode"], "warn");
        assert_eq!(case_namespace_block(Some("warn"))["mode"], "warn");
        assert_eq!(case_namespace_block(Some(" Enforce "))["mode"], "enforce");
        assert_eq!(case_namespace_block(Some("bogus"))["mode"], "warn");
        assert_eq!(
            case_namespace_block(Some("enforce"))["refusals"],
            serde_json::json!([
                "blocked: case_id_outside_agent_namespace",
                "blocked: agent_case_prefix_unassigned"
            ])
        );
    }

    #[test]
    fn escalation_block_normalises_unknown_tier_to_default() {
        // A junk configured tier must not advertise an unmodelled tier; parse
        // folds it to the medium default.
        let block = escalation_defaults_block("bananas", "escalate_to_human");
        assert_eq!(block["default_escalation_tier"], "medium");
    }

    #[test]
    fn projected_default_matches_member_suppression_boundary() {
        // The shipped default (medium) means only `low` acts autonomously — the
        // exact tier the member surface suppresses. This keeps the advertised
        // default consistent with the enforced view filter (RiskTier::is_member_suppressed).
        let block = escalation_defaults_block(DEFAULT_ESCALATION_TIER, DEFAULT_ESCALATION_POSTURE);
        let tier = block["default_escalation_tier"]
            .as_str()
            .expect("tier string");
        assert!(RiskTier::Low.is_member_suppressed());
        assert!(!RiskTier::parse(tier).is_member_suppressed());
    }
}
