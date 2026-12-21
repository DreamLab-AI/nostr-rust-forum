//! ADR-2024: escalation panels are bound to agents by the operator, never
//! selected by the request.
//!
//! Under the legacy rule a 31402 chooses its own panel (`a` tag, `panel` tag,
//! or the requester's own latest 31400), and a request that cites no panel and
//! declares `low` sets its own escalation boundary. ADR-2024 binds the panel
//! to the agent at registration (`agent_registry.panel_address`, written by
//! the auth worker's register endpoint, migration `0019`) and makes the
//! advertised default a floor when the operator has declared nothing
//! ([`governance::effective_tier_bound`]).
//!
//! Rollout is by the relay var `GOVERNANCE_PANEL_BINDING`:
//!
//! - `warn` (the default, also for an unset or unrecognised value): the relay
//!   computes both boundaries, **stores the legacy one**, and logs every case
//!   where the bound one differs. Nothing is refused and no stored tier moves.
//! - `enforce`: the relay stores the bound boundary.
//!
//! The record's precondition for `enforce` is a `warn`-phase log showing no
//! unexplained divergence on live cases. The relay publishes the mode it runs
//! in NIP-11 (`nostr_bbs.panel_binding`, [`crate::nip11::panel_binding_block`]),
//! and the forum client's boundary preview (`client-core`
//! `compute_boundary_under`) and kanban rationale prompt follow it: the legacy
//! rule under `warn`, the bound rule under `enforce`. The client still reads
//! the relay-stored tier for anything it acts on.

use std::sync::atomic::{AtomicBool, Ordering};

use nostr_bbs_core::event::NostrEvent;
use nostr_bbs_core::governance::{self, RiskTier};
use wasm_bindgen::JsValue;
use worker::*;

use super::nip_handlers::{plan_boundary_with, RequestBoundary};
use super::NostrRelayDO;

/// Name of the relay var that selects the rollout mode.
pub(crate) const GOVERNANCE_PANEL_BINDING_VAR: &str = "GOVERNANCE_PANEL_BINDING";

/// Adds the binding column. `ensure_schema` runs it on every cold start and
/// ignores the duplicate-column error, as it does for its other ALTERs. Held
/// identical to `migrations/0019_agent_panel_binding.sql` by a test.
pub(crate) const AGENT_PANEL_ADDRESS_ALTER_SQL: &str =
    "ALTER TABLE agent_registry ADD COLUMN panel_address TEXT";

/// The bound panel address of an active agent. The registry is written in
/// lower-case hex; the lookup normalises as `is_registered_agent` does.
pub(crate) const SELECT_AGENT_PANEL_ADDRESS_SQL: &str =
    "SELECT panel_address FROM agent_registry WHERE lower(pubkey) = lower(?1) AND active = 1 LIMIT 1";

/// The latest stored 31400 at an address.
const SELECT_PANEL_TAGS_SQL: &str =
    "SELECT tags FROM events WHERE kind = ?1 AND pubkey = ?2 AND d_tag = ?3 \
     ORDER BY created_at DESC LIMIT 1";

static MODE_LOGGED: AtomicBool = AtomicBool::new(false);

/// The rollout phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PanelBindingMode {
    /// Compute both, store the legacy boundary, log divergence.
    Warn,
    /// Store the operator-bound boundary.
    Enforce,
}

impl PanelBindingMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            PanelBindingMode::Warn => "warn",
            PanelBindingMode::Enforce => "enforce",
        }
    }
}

/// Parse `GOVERNANCE_PANEL_BINDING`, trimmed and case-insensitive: `enforce`
/// enforces; `warn`, unset, empty and anything unrecognised are `warn`.
pub(crate) fn panel_binding_mode_var(raw: Option<&str>) -> PanelBindingMode {
    match raw.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("enforce") => PanelBindingMode::Enforce,
        _ => PanelBindingMode::Warn,
    }
}

/// Whether the var is unset or one of the two documented values.
pub(crate) fn panel_binding_mode_is_known(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        None | Some("") | Some("warn") | Some("enforce")
    )
}

/// The ADR-2024 boundary for one 31402.
///
/// `bound_panel_tags` are the tags of the panel the operator bound to the
/// requester, or `None` when it has no binding (including every member kanban
/// request). The request's own `a` and `panel` tags play no part: the caller
/// never resolves them for this answer.
pub(crate) fn plan_bound_request_boundary(
    case_id: &str,
    request_pubkey: &str,
    request_tags: &[Vec<String>],
    request_content: &str,
    bound_panel_tags: Option<&[Vec<String>]>,
    advertised_default: RiskTier,
    calibration_key: &[u8],
) -> RequestBoundary {
    plan_boundary_with(
        governance::effective_tier_bound,
        case_id,
        request_pubkey,
        request_tags,
        request_content,
        bound_panel_tags,
        advertised_default,
        calibration_key,
    )
}

/// A difference between the two answers, for the `warn`-phase log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Divergence {
    pub legacy: RiskTier,
    pub bound: RiskTier,
}

/// Which boundary is stored, and whether the two disagreed.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BoundaryChoice {
    pub stored: RequestBoundary,
    pub divergence: Option<Divergence>,
}

/// Pick the stored boundary for the rollout phase.
pub(crate) fn choose_boundary(
    mode: PanelBindingMode,
    legacy: RequestBoundary,
    bound: RequestBoundary,
) -> BoundaryChoice {
    let divergence = (legacy.effective != bound.effective).then_some(Divergence {
        legacy: legacy.effective,
        bound: bound.effective,
    });
    let stored = match mode {
        PanelBindingMode::Warn => legacy,
        PanelBindingMode::Enforce => bound,
    };
    BoundaryChoice { stored, divergence }
}

impl NostrRelayDO {
    /// The rollout mode from `GOVERNANCE_PANEL_BINDING`. The first call in an
    /// isolate logs it, and an unrecognised value loudly.
    pub(crate) fn panel_binding_mode(&self) -> PanelBindingMode {
        let raw = self
            .env
            .var(GOVERNANCE_PANEL_BINDING_VAR)
            .ok()
            .map(|v| v.to_string());
        let mode = panel_binding_mode_var(raw.as_deref());
        if !MODE_LOGGED.swap(true, Ordering::Relaxed) {
            if panel_binding_mode_is_known(raw.as_deref()) {
                console_log!("governance panel binding: mode {}", mode.as_str());
            } else {
                console_warn!("{GOVERNANCE_PANEL_BINDING_VAR}={raw:?} unrecognised; using warn");
            }
        }
        mode
    }

    /// The tags of the panel the operator bound to `event`'s author.
    ///
    /// `None` when the author has no active registry row, no binding, a
    /// binding to a panel it authored itself, or a bound panel that is not
    /// stored. A database without migration 0019's column reads as no binding,
    /// which in `warn` changes nothing that is stored.
    pub(crate) async fn bound_panel_tags(&self, event: &NostrEvent) -> Option<Vec<Vec<String>>> {
        let db = self.env.d1("DB").ok()?;

        #[derive(serde::Deserialize)]
        struct AddressRow {
            panel_address: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct TagsRow {
            tags: String,
        }

        let raw = db
            .prepare(SELECT_AGENT_PANEL_ADDRESS_SQL)
            .bind(&[JsValue::from_str(&event.pubkey)])
            .ok()?
            .first::<AddressRow>(None)
            .await
            .ok()
            .flatten()?
            .panel_address?;
        let address = governance::parse_panel_address(&raw)?;
        if !address.may_govern(&event.pubkey) {
            console_warn!(
                "ADR-2024: agent {} is bound to a panel it authored; treated as unbound",
                event.pubkey
            );
            return None;
        }
        let row = db
            .prepare(SELECT_PANEL_TAGS_SQL)
            .bind(&[
                JsValue::from_f64(governance::KIND_PANEL_DEFINITION as f64),
                JsValue::from_str(&address.pubkey),
                JsValue::from_str(&address.d),
            ])
            .ok()?
            .first::<TagsRow>(None)
            .await
            .ok()
            .flatten()?;
        serde_json::from_str::<Vec<Vec<String>>>(&row.tags).ok()
    }
}
