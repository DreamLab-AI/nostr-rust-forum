//! Event broadcasting, NIP-16 event treatment classification,
//! rate limiting, and wire protocol helpers.

use nostr_bbs_core::event::NostrEvent;
use worker::*;

use super::calendar_projection;
use super::filter::{event_matches_filters, tag_value, NostrFilter};
use super::kanban_zone;
#[cfg(test)]
use super::nip42::protected_read_permitted;
use super::nip42::{is_protected_read_kind, protected_read_permitted_with_keys};
use super::nip_handlers::ReadDecision;
use super::NostrRelayDO;
use crate::zone_config::ZoneConfig;

// ---------------------------------------------------------------------------
// NIP-16 event treatment
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum EventTreatment {
    Regular,
    Replaceable,
    Ephemeral,
    ParameterizedReplaceable,
}

#[doc(hidden)]
pub fn event_treatment(kind: u64) -> EventTreatment {
    if (20000..30000).contains(&kind) {
        EventTreatment::Ephemeral
    } else if (10000..20000).contains(&kind) || kind == 0 || kind == 3 {
        EventTreatment::Replaceable
    } else if (30000..40000).contains(&kind) {
        EventTreatment::ParameterizedReplaceable
    } else {
        EventTreatment::Regular
    }
}

// ---------------------------------------------------------------------------
// Broadcasting
// ---------------------------------------------------------------------------

/// The `p`-tagged recipients of `event` when its kind is protected-read, else
/// `None` (nothing to gate).
fn protected_recipients(event: &NostrEvent) -> Option<Vec<String>> {
    is_protected_read_kind(event.kind).then(|| {
        event
            .tags
            .iter()
            .filter(|t| t.len() >= 2 && t[0] == "p")
            .map(|t| t[1].clone())
            .collect()
    })
}

/// A broadcast delivery candidate: a session's authed pubkey (if any), its
/// WebSocket, and a snapshot of its (sub_id, filters) subscriptions.
type DeliveryCandidate = (Option<String>, WebSocket, Vec<(String, Vec<NostrFilter>)>);

/// Whether live delivery of `kind` must pass the per-recipient read gate
/// (`authorize_event`), as REQ does. Zone-scoped channel kinds (40
/// definitions, 41 metadata, 42 content), NIP-52 calendar and kanban kinds.
/// Kind 41 was missing (review F5): REQ withheld Hidden-zone channel
/// metadata but the live push served it to any `{"kinds":[41]}` subscriber.
pub(crate) fn needs_read_gate(kind: u64) -> bool {
    matches!(kind, 40..=42)
        || super::nip_handlers::is_reference_kind(kind)
        || calendar_projection::is_projected_calendar_kind(kind)
        || nostr_bbs_core::is_kanban_kind(kind)
}

impl NostrRelayDO {
    pub(crate) async fn broadcast_event(&self, event: &NostrEvent) {
        // NIP-59: kind-1059 (Sealed DMs) must only be delivered to the session
        // whose authenticated pubkey matches the event's `p` tag recipient.
        let kind_1059_recipient: Option<String> = if event.kind == 1059 {
            tag_value(event, "p")
        } else {
            None
        };

        // Only zone-scoped kinds (kind-40 defs, kind-42 content, NIP-52 calendar,
        // kanban boards/cards) and events that quote a card require the per-recipient read gate. Everything
        // else broadcasts to every matching subscriber as before, so the common
        // hot path adds no async work.
        let needs_gate = needs_read_gate(event.kind) || kanban_zone::quoted(event).is_some();

        // Snapshot delivery candidates so we never hold the `sessions` borrow
        // across the async zone/cohort lookups in the read gate below.
        let candidates: Vec<DeliveryCandidate> = {
            let sessions = self.sessions.borrow();
            sessions
                .values()
                .map(|s| {
                    (
                        s.authed_pubkey.clone(),
                        s.ws.clone(),
                        s.subscriptions
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    )
                })
                .collect()
        };

        let zones = if needs_gate {
            Some(ZoneConfig::load(&self.env))
        } else {
            None
        };

        // Protected kinds ({4,13,14,1059,30910-30916}) are decided per event AND per
        // session, here as on REQ and COUNT. The REQ gates look at the kinds a
        // filter names, and a filter that omits `kinds` names none, so it is
        // stored as a live subscription and would otherwise be handed every
        // later moderation event (plaintext reasons and targets) and DM envelope
        // (recipient, timing) with no check at all.
        let protected_recipients = protected_recipients(event);
        let auth_mode = self.auth_mode();

        for (authed_pubkey, ws, subscriptions) in &candidates {
            // Phase 2: the session's inbox keys, looked up only for a wrap and
            // only with the feature on, so the hot path adds no async work.
            let inbox_keys: Vec<String> = match authed_pubkey {
                Some(pk) if event.kind == 1059 => {
                    let mut keys = self.cached_recipient_keys(pk).await;
                    // ADR-2028: a zone's epoch-key wrap goes to its cohort.
                    keys.extend(self.epoch_read_keys(authed_pubkey).await);
                    keys
                }
                _ => Vec::new(),
            };
            if let Some(recipients) = &protected_recipients {
                if !protected_read_permitted_with_keys(
                    event.kind,
                    &event.pubkey,
                    recipients,
                    authed_pubkey.as_deref(),
                    &inbox_keys,
                    auth_mode,
                ) {
                    continue;
                }
            }

            // For kind-1059 events, skip sessions not authenticated as the
            // intended recipient.
            if let Some(ref recipient) = kind_1059_recipient {
                match authed_pubkey {
                    Some(pk) if pk == recipient => {}
                    Some(_) if inbox_keys.iter().any(|k| k.eq_ignore_ascii_case(recipient)) => {}
                    _ => continue,
                }
            }

            // Apply the SAME per-recipient read gate REQ uses, so the live-push
            // path cannot leak zone-private channel content or non-public calendar
            // events to a subscriber who could not have read them via an initial
            // REQ. `deliver` is the (possibly calendar-projected) event to send,
            // or None to withhold; for non-zone-scoped events the gate is skipped.
            let deliver: Option<NostrEvent> = if let Some(zones) = &zones {
                if !subscriptions
                    .iter()
                    .any(|(_, filters)| event_matches_filters(event, filters))
                {
                    continue;
                }
                let ctx = self.resolve_viewer_context(authed_pubkey.clone()).await;
                match self.authorize_event(event, &ctx, zones, None).await {
                    ReadDecision::Deliver => Some(event.clone()),
                    ReadDecision::DeliverAs(out) => Some(out),
                    ReadDecision::Withhold => continue,
                }
            } else {
                None
            };

            for (sub_id, filters) in subscriptions {
                if event_matches_filters(event, filters) {
                    match &deliver {
                        Some(out) => Self::send_event(ws, sub_id, out),
                        None => Self::send_event(ws, sub_id, event),
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Default maximum EVENT/REQ/COUNT frames per second per IP, when the
/// `RATE_LIMIT_MSGS_PER_SEC` env var is unset. Note the limit is per IP, so
/// several users behind one NAT share a single budget — a client booting the
/// forum sends ~10 frames (initial REQs, kind-0/10002 publishes, post-AUTH
/// replay), which is why the old hardcoded 10 broke concurrent boots. The
/// forum client also self-paces below this (`relay.rs MAX_SENDS_PER_SECOND`).
const DEFAULT_MAX_MSGS_PER_SECOND: usize = 30;

impl NostrRelayDO {
    /// Per-IP frame budget: `RATE_LIMIT_MSGS_PER_SEC` env var, else
    /// [`DEFAULT_MAX_MSGS_PER_SECOND`]. Cached after first resolution.
    fn max_msgs_per_second(&self) -> usize {
        if let Some(v) = self.rate_limit_per_sec.get() {
            return v;
        }
        let v = self
            .env
            .var("RATE_LIMIT_MSGS_PER_SEC")
            .ok()
            .and_then(|s| s.to_string().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_MSGS_PER_SECOND);
        self.rate_limit_per_sec.set(Some(v));
        v
    }

    /// Per-IP sliding-window frame limiter.
    ///
    /// Atomicity (Finding-3): this is deliberately NOT the shared KV
    /// `nostr_bbs_rate_limit::check_rate_limit`, whose non-atomic get-then-put
    /// lets concurrent requests each read the same pre-increment counter and
    /// burst past the limit. All relay WebSocket traffic is routed to a single
    /// named Durable Object instance (`env.durable_object("RELAY").get_by_name(
    /// "main")`), which runs single-threaded in one V8 isolate. The read
    /// (`timestamps.len()`) and the write (`timestamps.push`) execute
    /// synchronously with no `.await` between them, so no other task can
    /// interleave: the check-and-increment is atomic by construction and the
    /// per-IP budget is enforced exactly, with no oversell window.
    ///
    /// Residual window: the `rate_limits` map is in-memory and is not restored
    /// by `recover_session`, so a DO hibernation clears it. The first second
    /// after a wake therefore starts each IP with a fresh empty window, allowing
    /// at most one extra `limit`-sized burst per hibernation cycle. This is
    /// bounded and self-heals within the 1s window; persisting the sliding
    /// window to DO storage on every frame would cost a storage write per
    /// message purely to shave a single post-wake burst, which is not worth it.
    pub(crate) fn check_rate_limit(&self, ip: &str) -> bool {
        let now = js_sys::Date::now();
        let cutoff = now - 1000.0;
        let limit = self.max_msgs_per_second();

        let mut rate_limits = self.rate_limits.borrow_mut();
        let timestamps = rate_limits.entry(ip.to_string()).or_default();
        timestamps.retain(|&ts| ts >= cutoff);

        if timestamps.len() >= limit {
            return false;
        }
        timestamps.push(now);
        true
    }
}

// ---------------------------------------------------------------------------
// Wire protocol helpers
// ---------------------------------------------------------------------------

impl NostrRelayDO {
    pub(crate) fn send(ws: &WebSocket, msg: &serde_json::Value) {
        if let Ok(json_str) = serde_json::to_string(msg) {
            let _ = ws.send_with_str(&json_str);
        }
    }

    pub(crate) fn send_ok(ws: &WebSocket, id: &str, ok: bool, msg: &str) {
        Self::send(ws, &serde_json::json!(["OK", id, ok, msg]));
    }

    pub(crate) fn send_notice(ws: &WebSocket, msg: &str) {
        Self::send(ws, &serde_json::json!(["NOTICE", msg]));
    }

    pub(crate) fn send_event(ws: &WebSocket, sub_id: &str, event: &NostrEvent) {
        Self::send(ws, &serde_json::json!(["EVENT", sub_id, event]));
    }

    pub(crate) fn send_eose(ws: &WebSocket, sub_id: &str) {
        Self::send(ws, &serde_json::json!(["EOSE", sub_id]));
    }

    /// NIP-42 / NIP-01e: terminate a subscription the relay refuses to serve,
    /// carrying a machine-readable reason (`auth-required: …`, `restricted: …`).
    /// Used when an unauthenticated session requests a protected-read kind.
    pub(crate) fn send_closed(ws: &WebSocket, sub_id: &str, msg: &str) {
        Self::send(ws, &serde_json::json!(["CLOSED", sub_id, msg]));
    }

    pub(crate) fn send_auth(ws: &WebSocket, challenge: &str) {
        Self::send(ws, &serde_json::json!(["AUTH", challenge]));
    }

    pub(crate) fn send_count(ws: &WebSocket, sub_id: &str, count: u64) {
        Self::send(ws, &count_answer(sub_id, count, false));
    }
}

/// The NIP-45 answer to a COUNT. `cut`: more matched than were counted, which
/// the NIP's optional `approximate` key says; an exact answer omits the key.
pub(crate) fn count_answer(sub_id: &str, count: u64, cut: bool) -> serde_json::Value {
    let mut answer = serde_json::json!({ "count": count });
    if cut {
        answer["approximate"] = true.into();
    }
    serde_json::json!(["COUNT", sub_id, answer])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── event_treatment ──────────────────────────────────────────────────

    #[test]
    fn regular_kind_1() {
        assert_eq!(event_treatment(1), EventTreatment::Regular);
    }

    #[test]
    fn regular_kind_4() {
        assert_eq!(event_treatment(4), EventTreatment::Regular);
    }

    #[test]
    fn regular_kind_7() {
        assert_eq!(event_treatment(7), EventTreatment::Regular);
    }

    #[test]
    fn regular_kind_40() {
        assert_eq!(event_treatment(40), EventTreatment::Regular);
    }

    #[test]
    fn regular_kind_42() {
        assert_eq!(event_treatment(42), EventTreatment::Regular);
    }

    #[test]
    fn regular_kind_9735() {
        assert_eq!(event_treatment(9735), EventTreatment::Regular);
    }

    #[test]
    fn replaceable_kind_0_profile() {
        assert_eq!(event_treatment(0), EventTreatment::Replaceable);
    }

    #[test]
    fn replaceable_kind_3_contacts() {
        assert_eq!(event_treatment(3), EventTreatment::Replaceable);
    }

    #[test]
    fn replaceable_kind_10000() {
        assert_eq!(event_treatment(10000), EventTreatment::Replaceable);
    }

    #[test]
    fn replaceable_kind_10002() {
        assert_eq!(event_treatment(10002), EventTreatment::Replaceable);
    }

    #[test]
    fn replaceable_kind_19999() {
        assert_eq!(event_treatment(19999), EventTreatment::Replaceable);
    }

    #[test]
    fn ephemeral_kind_20000() {
        assert_eq!(event_treatment(20000), EventTreatment::Ephemeral);
    }

    #[test]
    fn ephemeral_kind_25000() {
        assert_eq!(event_treatment(25000), EventTreatment::Ephemeral);
    }

    #[test]
    fn ephemeral_kind_29999() {
        assert_eq!(event_treatment(29999), EventTreatment::Ephemeral);
    }

    #[test]
    fn parameterized_replaceable_kind_30000() {
        assert_eq!(
            event_treatment(30000),
            EventTreatment::ParameterizedReplaceable
        );
    }

    #[test]
    fn parameterized_replaceable_kind_30023_article() {
        assert_eq!(
            event_treatment(30023),
            EventTreatment::ParameterizedReplaceable
        );
    }

    #[test]
    fn parameterized_replaceable_kind_39999() {
        assert_eq!(
            event_treatment(39999),
            EventTreatment::ParameterizedReplaceable
        );
    }

    // ── boundary tests ──────────────────────────────────────────────────

    #[test]
    fn boundary_9999_is_regular() {
        assert_eq!(event_treatment(9999), EventTreatment::Regular);
    }

    #[test]
    fn boundary_10000_is_replaceable() {
        assert_eq!(event_treatment(10000), EventTreatment::Replaceable);
    }

    #[test]
    fn boundary_20000_is_ephemeral() {
        assert_eq!(event_treatment(20000), EventTreatment::Ephemeral);
    }

    #[test]
    fn boundary_30000_is_param_replaceable() {
        assert_eq!(
            event_treatment(30000),
            EventTreatment::ParameterizedReplaceable
        );
    }

    #[test]
    fn boundary_40000_is_regular() {
        assert_eq!(event_treatment(40000), EventTreatment::Regular);
    }

    // ── NIP-98 kind 27235 is regular (not in any special range) ─────────

    #[test]
    fn nip98_kind_27235_is_ephemeral() {
        // 27235 falls in ephemeral range (20000..30000)
        assert_eq!(event_treatment(27235), EventTreatment::Ephemeral);
    }

    // ── kind 0 and 3 special cases ──────────────────────────────────────

    #[test]
    fn kind_0_and_3_are_replaceable_despite_low_range() {
        // NIP-01 specifies kinds 0 and 3 are replaceable, even though
        // they're below the 10000-19999 range
        assert_eq!(event_treatment(0), EventTreatment::Replaceable);
        assert_eq!(event_treatment(3), EventTreatment::Replaceable);
    }

    #[test]
    fn kind_1_is_not_replaceable() {
        assert_ne!(event_treatment(1), EventTreatment::Replaceable);
    }

    #[test]
    fn kind_2_is_regular() {
        assert_eq!(event_treatment(2), EventTreatment::Regular);
    }

    // ── NIP-65 kind-10002 (relay list) is replaceable ───────────────────

    #[test]
    fn nip65_kind_10002_relay_list_is_replaceable() {
        // kind-10002 falls in the replaceable range (10000..20000)
        assert_eq!(event_treatment(10002), EventTreatment::Replaceable);
    }

    // ── NIP-31 kind-31990 (handler information) is parameterized-replaceable ──

    #[test]
    fn kind_31990_handler_info_is_param_replaceable() {
        // kind-31990 falls in the parameterized replaceable range (30000..40000)
        assert_eq!(
            event_treatment(31990),
            EventTreatment::ParameterizedReplaceable
        );
    }

    // ── NIP-59 kind-1059 (sealed DM) is regular ─────────────────────────

    #[test]
    fn nip59_kind_1059_sealed_dm_is_regular() {
        // kind-1059 is a regular event (no special replacement semantics)
        assert_eq!(event_treatment(1059), EventTreatment::Regular);
    }

    #[test]
    fn only_protected_kinds_have_broadcast_recipients_to_gate() {
        use super::super::nip42::AuthMode;
        let mk = |kind: u64| NostrEvent {
            id: "i".into(),
            pubkey: "author".into(),
            created_at: 1,
            kind,
            tags: vec![vec!["p".into(), "bob".into()], vec!["e".into(), "x".into()]],
            content: String::new(),
            sig: String::new(),
        };
        assert_eq!(protected_recipients(&mk(4)), Some(vec!["bob".to_string()]));
        assert_eq!(
            protected_recipients(&mk(30910)),
            Some(vec!["bob".to_string()])
        );
        assert_eq!(
            protected_recipients(&mk(42)),
            None,
            "channel posts are zone-gated, not protected-read"
        );

        // The decision the loop applies, for an unauthenticated kinds-less subscriber:
        let dm = mk(4);
        let r = protected_recipients(&dm).unwrap();
        assert!(!protected_read_permitted(
            4,
            &dm.pubkey,
            &r,
            None,
            AuthMode::Nip42
        ));
        assert!(protected_read_permitted(
            4,
            &dm.pubkey,
            &r,
            Some("bob"),
            AuthMode::Nip42
        ));
        assert!(!protected_read_permitted(
            4,
            &dm.pubkey,
            &r,
            Some("mallory"),
            AuthMode::Nip42
        ));
        let ban = mk(30910);
        let r = protected_recipients(&ban).unwrap();
        assert!(!protected_read_permitted(
            30910,
            &ban.pubkey,
            &r,
            None,
            AuthMode::Nip42
        ));
        assert!(protected_read_permitted(
            30910,
            &ban.pubkey,
            &r,
            Some("anyone-authed"),
            AuthMode::Nip42
        ));
    }
}

#[cfg(test)]
mod read_gate_kind_tests {
    use super::needs_read_gate;

    #[test]
    fn every_zone_scoped_channel_kind_is_gated_live() {
        for kind in [40, 41, 42] {
            assert!(needs_read_gate(kind), "kind {kind}");
        }
        for kind in [7, 1111, 1984] {
            assert!(needs_read_gate(kind), "reference kind {kind} (F4)");
        }
        assert!(!needs_read_gate(1), "an ordinary note is not zone-scoped");
    }
}
