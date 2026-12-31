//! Nostr Relay Durable Object (NIP-01 WebSocket relay).
//!
//! Handles WebSocket connections, NIP-01 message protocol (EVENT/REQ/CLOSE),
//! event validation, Schnorr signature verification via `nostr_bbs_core`, whitelist
//! gating, and subscription-based event broadcasting.
//!
//! Uses D1 for persistent event storage and in-memory maps for per-connection
//! subscriptions and rate limiting.
//!
//! The `DurableObject` trait methods take `&self`, so all mutable state is
//! wrapped in `RefCell` for interior mutability. This is safe because the DO
//! runs single-threaded in a V8 isolate.
//!
//! ## Module structure
//!
//! - `session` -- Session lifecycle (find, recover, remove, idle alarm)
//! - `filter` -- NIP-01 filter type, SQL query builder, in-memory matching
//! - `broadcast` -- Event broadcasting, NIP-16 treatment, wire protocol, rate limiting
//! - `nip_handlers` -- NIP-01/09/42/45 protocol handlers, event storage, whitelist
//! - `panel_binding` -- ADR-2024 operator-bound escalation panels (`GOVERNANCE_PANEL_BINDING`)
//! - `governance_deletion` -- KF-44: a kind-5 may not delete a projected governance envelope
//! - `case_namespace` -- per-agent case-id prefixes for kind-31402 (`GOVERNANCE_CASE_NAMESPACE`)
//! - `private_senders` -- who may send a private message (ADR-2058)
//! - `sanctions` -- what a banned or muted member may still publish
//! - `section_stats` -- `SECTION-STATS`: one section's topics with activity and counts (ADR-2038)
//! - `topic_page` -- `TOPIC-PAGE`: one numbered page of one topic's posts (ADR-2039)
//! - `post_rules` -- the SQL tag readers `SECTION-STATS` builds its statements from
//! - `single_flight` -- one computation per key at a time, for both verbs

pub(crate) mod appeal_gate;
mod broadcast;
mod calendar_projection;
pub(crate) mod case_holding;
pub(crate) mod case_namespace;
#[cfg(test)]
mod d_tag_tests;
pub(crate) mod decision_binding;
mod decision_evidence;
pub(crate) mod decision_gate;
#[cfg(test)]
mod decision_level_tests;
pub(crate) mod envelope_repair;
mod filter;
mod governance_deletion;
#[cfg(test)]
pub(crate) mod governance_evidence_tests;
#[cfg(test)]
pub(crate) mod governance_harness;
#[cfg(test)]
mod index_choice_tests;
mod kanban_gate;
mod kanban_request;
mod kanban_zone;
#[cfg(test)]
mod moderator_removal_tests;
#[cfg(test)]
mod proposal_expiry_tests;
#[cfg(test)]
mod removal_is_a_fact_tests;
pub(crate) use kanban_gate::{KANBAN_MOVE_APPROVALS_CREATE_SQL, KANBAN_MOVE_APPROVALS_INDEX_SQL};
mod membership;
mod message_count;
pub(crate) mod mod_cache;
#[cfg(test)]
mod nip17_adoption_tests;
mod nip42;
mod nip_handlers;
#[cfg(test)]
mod panel_action_tests;
mod panel_binding;
#[cfg(test)]
mod panel_binding_tests;
mod post_rules;
mod private_senders;
pub(crate) mod projection_schema;
mod push_fanout;
mod read_cache;
pub(crate) mod readable;
pub(crate) mod receipts;
pub(crate) mod reference_lookup;
mod sanctions;
mod section_stats;
mod session;
mod single_flight;
mod storage;
pub(crate) mod supersession_gate;
mod topic_groups;
mod topic_page;
mod visitors;
mod writes_closed;

use crate::auth::AdminCache;
pub(crate) use case_namespace::{
    case_namespace_mode_var, AGENT_CASE_PREFIX_ALTER_SQL, GOVERNANCE_CASE_NAMESPACE_VAR,
};
pub(crate) use mod_cache::ModCache;
#[cfg(test)]
pub(crate) use nip_handlers::CASE_UPSERT_SQL;
pub(crate) use panel_binding::{
    panel_binding_mode_var, AGENT_PANEL_ADDRESS_ALTER_SQL, GOVERNANCE_PANEL_BINDING_VAR,
};
use read_cache::{ActivityLedger, TtlCache, LOOKUP_TTL_SECS, NEGATIVE_LOOKUP_TTL_SECS};
#[cfg(test)]
pub(crate) use storage::ADDRESSABLE_INSERT_SQL;
#[cfg(test)]
pub(crate) use storage::WHITELIST_LOOKUP_SQL;

#[cfg(feature = "test-exports")]
#[doc(hidden)]
pub mod test_exports {
    pub use super::broadcast::{event_treatment, EventTreatment};
    pub use super::filter::{d_tag_value, event_matches_filters, tag_value, NostrFilter};
    pub use super::mod_cache::{resolve_block, ActionRow, Block, ModCache};
    pub use super::nip42::{
        allowlist_denial_reason, canonical_relay_url, evaluate_auth_event, is_protected_read_kind,
        parse_auth_mode, protected_read_blocked, relay_urls_match, write_auth_ok, AuthMode,
        AuthVerdict, AUTH_MAX_SKEW_SECS, KIND_AUTH, PROTECTED_READ_KINDS,
    };
    pub use super::nip_handlers::{
        device_keys_enabled_var, effective_principal, response_admission, ResponseAdmission,
    };
    pub use super::sanctions::allowed_while_sanctioned;
}

use std::cell::RefCell;
use std::collections::HashMap;
pub(crate) use storage::EventRow;

use nostr_bbs_core::event::NostrEvent;
use worker::*;

use session::{generate_challenge, SessionInfo};

// NIP-42 AUTH mode parsing is shared with the NIP-11 relay-info document
// (`crate::nip11`) so the advertised `auth_required` can never drift from the
// mode the handlers actually enforce.
pub(crate) use nip42::{parse_auth_mode, AuthMode, PROTECTED_READ_KINDS};

/// The NIP-11 `nostr_bbs.section_stats` block (ADR-2038): the verb, the wire
/// version and the answer's caps, from the constants the handler enforces.
pub(crate) fn section_stats_advert() -> serde_json::Value {
    serde_json::json!({
        "verb": section_stats::VERB,
        "version": section_stats::VERSION,
        "max_topics": section_stats::MAX_TOPICS,
        "count_visit_cap": section_stats::COUNT_VISIT_CAP,
        "memo_secs": section_stats::MEMO_TTL_SECS,
    })
}

/// The NIP-11 `nostr_bbs.topic_page` block (ADR-2039): the verb, the wire
/// version, the page size and the caps, from the constants the handler
/// enforces.
pub(crate) fn topic_page_advert() -> serde_json::Value {
    serde_json::json!({
        "verb": topic_page::VERB,
        "version": topic_page::VERSION,
        "per_page": topic_page::PER_PAGE,
        "walk_cap": topic_page::WALK_CAP,
        "memo_secs": topic_page::MEMO_TTL_SECS,
    })
}

/// Maximum WebSocket connections per IP address.
const MAX_CONNECTIONS_PER_IP: u32 = 20;

/// Maximum filters accepted per REQ/COUNT frame. Matches the `max_filters`
/// value advertised in NIP-11 (`nip11.rs`). Each filter is a separate D1 query
/// in `query_events`, so an uncapped frame is a request-amplification DoS
/// (especially on the unauthenticated COUNT path).
const MAX_FILTERS: usize = 10;

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

/// DO-storage key holding the next session id to issue (see
/// [`NostrRelayDO::allocate_session_id`]).
pub(crate) const SESSION_ID_MARK_KEY: &str = "session_id_mark";

#[durable_object]
pub struct NostrRelayDO {
    pub(crate) state: State,
    pub(crate) env: Env,
    pub(crate) sessions: RefCell<HashMap<u64, SessionInfo>>,
    /// REQs between their cap check and storing their subscription (see
    /// [`session::PendingReqs`]): a CLOSE that lands while one awaits
    /// cancels it, so no orphan subscription is left behind.
    pub(crate) pending_reqs: RefCell<session::PendingReqs>,
    pub(crate) next_session_id: RefCell<u64>,
    pub(crate) rate_limits: RefCell<HashMap<String, Vec<f64>>>,
    /// What each address may have read for its follow-up questions about topics.
    pub(crate) follow_ups: message_count::Allowance,
    /// Lazily-resolved per-IP message budget per rolling second (EVENT/REQ/
    /// COUNT frames). `RATE_LIMIT_MSGS_PER_SEC` env var, else the built-in
    /// default. Cached after first read — `Env::var` crosses the JS boundary.
    pub(crate) rate_limit_per_sec: std::cell::Cell<Option<usize>>,
    pub(crate) connection_counts: RefCell<HashMap<String, u32>>,
    /// WI-2: 60s-TTL cache of active ban/mute actions keyed by target pubkey.
    pub(crate) mod_cache: ModCache,
    /// P2-03: 5-minute TTL cache for admin status, eliminating redundant D1
    /// queries on the EVENT hot path.
    pub(crate) admin_cache: AdminCache,
    /// ADR-2018: 60s-TTL memo of channel → zone (positive results only).
    pub(crate) channel_zone_cache: TtlCache<String>,
    /// F4: memos of the channels referenced event ids belong to.
    pub(crate) ref_memos: reference_lookup::TargetMemos,
    /// Short-TTL memo of channels with no channel_zones row (finding 4).
    pub(crate) channel_zone_none_cache: TtlCache<()>,
    /// Short-TTL memo of the zone of each stored kanban board, by coordinate,
    /// for reading its cards.
    pub(crate) board_zone_cache: TtlCache<kanban_zone::StoredBoard>,
    /// Memory copy of message-count snapshots per `(value, since)`; the
    /// durable copy is in DO storage (`count_snap:` keys).
    pub(crate) count_cache: TtlCache<read_cache::CountSnapshot>,
    /// Count keys with a full count running in this isolate (single-flight).
    pub(crate) count_inflight: RefCell<std::collections::HashSet<String>>,
    /// Full counts or rolls running in this isolate, across keys.
    pub(crate) count_full_running: std::cell::Cell<u32>,
    /// ADR-2018: 60s-TTL memo of pubkey → (cohorts, whitelist is_admin).
    pub(crate) cohort_cache: TtlCache<(Vec<String>, bool)>,
    /// ADR-2018: 60s-TTL memo of device pubkey → owner (None = not a device key).
    pub(crate) device_link_cache: TtlCache<Option<crate::trust::DeviceLink>>,
    /// Phase 2: 60s memo of recipient key → `(owner, revoked)` (None = unregistered).
    pub(crate) recipient_row_cache: TtlCache<Option<(String, bool)>>,
    /// Phase 2: 60s memo of owner → unrevoked inbox keys. Never filled at AUTH:
    /// `save_auth` persists only the pubkey, so it is looked up on demand.
    pub(crate) recipient_keys_cache: TtlCache<Vec<String>>,
    /// ADR-2028: 60s memo of epoch key → zone (positive results only).
    pub(crate) epoch_zone_cache: TtlCache<String>,
    /// ADR-2028: 60s memo of all registered epoch rows under one key (non-empty only).
    pub(crate) epoch_rows_cache: TtlCache<Vec<(String, String)>>,
    /// ADR-2028: 60s memo of `zone/epoch` → first stored pubkey (positive only).
    pub(crate) zone_epoch_cache: TtlCache<String>,
    /// ADR-2040: per-zone rotation state for the event-path gates.
    pub(crate) zone_rotation_cache: TtlCache<crate::zone_rotation::RotationMemo>,
    /// ADR-2040: zones whose memo load just failed (fail-open marker, short TTL).
    pub(crate) zone_rotation_failopen: TtlCache<()>,
    /// ADR-2018: per-pubkey throttle for the trust-ledger activity writes.
    pub(crate) activity: ActivityLedger,
    /// ADR-2038: computed `SECTION-STATS` payloads per channel, reused for
    /// `section_stats::MEMO_TTL_SECS`. Read only after admission.
    pub(crate) section_stats_cache: TtlCache<Result<serde_json::Value, String>>,
    visitors: std::cell::RefCell<visitors::Visitors>,
    group_write: std::cell::Cell<bool>,
    /// ADR-2038: one computation per channel, a few at once.
    pub(crate) section_stats_flight: section_stats::SingleFlight,
    /// ADR-2038: until when (seconds) to skip migration 0017's roots index
    /// after finding it missing.
    pub(crate) section_stats_index_retry: std::cell::Cell<u64>,
    /// ADR-2057: the same for the stored reply counts' table.
    pub(crate) section_stats_counts_retry: std::cell::Cell<u64>,
    /// ADR-2039: the walked topics behind `TOPIC-PAGE` (read only after
    /// admission; told of every save and deletion) and their single flight.
    pub(crate) topic_pages: topic_page::TopicPages,
}

impl DurableObject for NostrRelayDO {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            sessions: RefCell::new(HashMap::new()),
            pending_reqs: RefCell::new(session::PendingReqs::default()),
            next_session_id: RefCell::new(1),
            rate_limits: RefCell::new(HashMap::new()),
            follow_ups: message_count::Allowance::new(js_sys::Date::now),
            rate_limit_per_sec: std::cell::Cell::new(None),
            connection_counts: RefCell::new(HashMap::new()),
            mod_cache: ModCache::new(),
            admin_cache: AdminCache::new(),
            channel_zone_cache: TtlCache::new(LOOKUP_TTL_SECS),
            ref_memos: reference_lookup::TargetMemos::new(
                LOOKUP_TTL_SECS,
                NEGATIVE_LOOKUP_TTL_SECS,
            ),
            channel_zone_none_cache: TtlCache::new(NEGATIVE_LOOKUP_TTL_SECS),
            board_zone_cache: TtlCache::new(NEGATIVE_LOOKUP_TTL_SECS),
            count_cache: TtlCache::new(read_cache::COUNT_CACHE_TTL_SECS),
            count_inflight: RefCell::new(std::collections::HashSet::new()),
            count_full_running: std::cell::Cell::new(0),
            cohort_cache: TtlCache::new(LOOKUP_TTL_SECS),
            device_link_cache: TtlCache::new(LOOKUP_TTL_SECS),
            recipient_row_cache: TtlCache::new(LOOKUP_TTL_SECS),
            recipient_keys_cache: TtlCache::new(LOOKUP_TTL_SECS),
            epoch_zone_cache: TtlCache::new(LOOKUP_TTL_SECS),
            epoch_rows_cache: TtlCache::new(LOOKUP_TTL_SECS),
            zone_epoch_cache: TtlCache::new(LOOKUP_TTL_SECS),
            zone_rotation_cache: TtlCache::new(LOOKUP_TTL_SECS),
            zone_rotation_failopen: TtlCache::new(crate::zone_rotation::MEMO_FAILOPEN_TTL_SECS),
            activity: ActivityLedger::new(),
            section_stats_cache: TtlCache::new(section_stats::MEMO_TTL_SECS),
            visitors: Default::default(),
            group_write: Default::default(),
            section_stats_flight: section_stats::SingleFlight::default(),
            section_stats_index_retry: std::cell::Cell::new(0),
            section_stats_counts_retry: std::cell::Cell::new(0),
            topic_pages: topic_page::TopicPages::default(),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        // The cron's envelope repair. The Worker forwards only
        // WebSocket upgrades here, so a plain POST to this path can come only
        // from its own `scheduled` handler.
        if req.headers().get("Upgrade")?.as_deref() != Some("websocket")
            && req.method() == Method::Post
            && req.path() == envelope_repair::REPAIR_PATH
        {
            return self.handle_envelope_repair().await;
        }
        if req.headers().get("Upgrade")?.as_deref() != Some("websocket") {
            return Response::error("Expected WebSocket", 426);
        }

        let ip = req
            .headers()
            .get("CF-Connecting-IP")?
            .unwrap_or_else(|| "unknown".to_string());

        // Connection rate limit. The slot is reserved in the same borrow as the
        // check: this method awaits below, and a second upgrade arriving in one
        // of those windows would otherwise read the same pre-increment count and
        // slip past the cap. Every early return after this point releases it.
        {
            let mut counts = self.connection_counts.borrow_mut();
            if !reserve_connection_slot(&mut counts, &ip, MAX_CONNECTIONS_PER_IP) {
                return Response::error("Too many connections", 429);
            }
        }

        // A DO woken from hibernation by this connection has lost its
        // in-memory sessions but still holds their sockets. Recover them
        // before allocating an id (so it cannot collide with a live socket's)
        // and before this connection publishes anything (so broadcasts reach
        // them). No-op when nothing hibernated.
        self.recover_untracked_sessions().await;

        let pair = match WebSocketPair::new() {
            Ok(pair) => pair,
            Err(e) => {
                release_connection_slot(&mut self.connection_counts.borrow_mut(), &ip);
                return Err(e);
            }
        };
        let server = pair.server;
        let client = pair.client;

        let session_id = self.allocate_session_id().await;

        // Tag the WebSocket so session data survives DO hibernation.
        // Tags are persisted by the runtime even when in-memory state is lost.
        self.state.accept_websocket_with_tags(
            &server,
            &[&format!("sid:{session_id}"), &format!("ip:{ip}")],
        );

        let challenge = generate_challenge(session_id);
        {
            let mut sessions = self.sessions.borrow_mut();
            sessions.insert(
                session_id,
                SessionInfo {
                    ws: server,
                    ip: ip.clone(),
                    subscriptions: HashMap::new(),
                    authed_pubkey: None,
                    challenge: challenge.clone(),
                },
            );
        }

        // NIP-42: persist the challenge to DO storage BEFORE sending it, so a
        // hibernation that occurs before the client answers can restore the same
        // challenge in `recover_session` and the client's original AUTH response
        // still validates (otherwise the recovered session mints a new challenge
        // the client never saw and every AUTH fails "challenge mismatch").
        self.save_challenge(session_id, &challenge).await;

        // NIP-42: Send AUTH challenge to the newly connected client
        {
            let sessions = self.sessions.borrow();
            if let Some(session) = sessions.get(&session_id) {
                Self::send_auth(&session.ws, &challenge);
            }
        }

        Response::from_websocket(client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        // Refuse an over-long frame before it is parsed or cloned: the
        // advertised `max_message_length` is a real bound, not a hint. The
        // runtime has already buffered the frame once by this point, so the
        // socket is closed (1009, message too big) rather than left open for
        // the sender to repeat it for free.
        let frame_len = match &message {
            WebSocketIncomingMessage::String(s) => s.len(),
            WebSocketIncomingMessage::Binary(b) => b.len(),
        };
        if nip_handlers::frame_too_long(frame_len) {
            Self::send_notice(&ws, nip_handlers::FRAME_TOO_LONG);
            let _ = ws.close(Some(1009), Some(nip_handlers::FRAME_TOO_LONG));
            return Ok(());
        }
        let msg = match message {
            WebSocketIncomingMessage::String(s) => s,
            WebSocketIncomingMessage::Binary(b) => String::from_utf8(b).unwrap_or_default(),
        };

        // Try to find the session in memory. If the DO woke from hibernation,
        // the in-memory sessions map is empty -- recover from WebSocket tags.
        let session_id = match self.find_session_id(&ws) {
            Some(id) => id,
            None => self.recover_session(&ws).await,
        };

        let ip = self
            .sessions
            .borrow()
            .get(&session_id)
            .map(|s| s.ip.clone())
            .unwrap_or_else(|| "unknown".into());

        let parsed: serde_json::Value = match serde_json::from_str(&msg) {
            Ok(v) => v,
            Err(_) => {
                Self::send_notice(&ws, "Invalid JSON");
                return Ok(());
            }
        };

        let arr = match parsed.as_array() {
            Some(a) if a.len() >= 2 => a.clone(),
            _ => {
                Self::send_notice(&ws, "Invalid message format");
                return Ok(());
            }
        };

        let msg_type = match arr[0].as_str() {
            Some(t) => t.to_string(),
            None => {
                Self::send_notice(&ws, "Invalid message format");
                return Ok(());
            }
        };

        match msg_type.as_str() {
            "EVENT" => {
                let event: NostrEvent = match serde_json::from_value(arr[1].clone()) {
                    Ok(e) => e,
                    Err(_) => {
                        Self::send_notice(&ws, "Invalid event");
                        return Ok(());
                    }
                };
                self.handle_event(session_id, &ws, &ip, event).await;
            }
            "REQ" => {
                let sub_id = match arr[1].as_str().filter(|s| sub_id_ok(s)) {
                    Some(s) => s.to_string(),
                    None => {
                        Self::send_notice(&ws, "Invalid subscription ID");
                        return Ok(());
                    }
                };
                let filters: Vec<filter::NostrFilter> = arr[2..]
                    .iter()
                    .filter_map(|v| serde_json::from_value(v.clone()).ok())
                    .collect();
                if filters.len() > MAX_FILTERS {
                    Self::send_notice(&ws, "too many filters (max 10)");
                    return Ok(());
                }
                self.handle_req(session_id, &ip, &sub_id, filters).await;
            }
            "CLOSE" => {
                // CLOSE and AUTH are frames too: leaving them off the limiter let
                // a client flood the DO for free. A CLOSE for a subscription the
                // session holds is exempt: it only sheds load.
                let sub_id = arr[1].as_str().filter(|s| sub_id_ok(s));
                // A REQ still awaiting counts as held: its CLOSE must reach
                // handle_close to cancel it even when the client is at its
                // frame budget (review: a rate-limited CLOSE left the orphan).
                let holds = sub_id.is_some_and(|id| {
                    self.sessions
                        .borrow()
                        .get(&session_id)
                        .is_some_and(|s| s.subscriptions.contains_key(id))
                        || self.pending_reqs.borrow().contains(session_id, id)
                });
                if !close_admitted(holds, || self.check_rate_limit(&ip)) {
                    Self::send_notice(&ws, "rate limit exceeded");
                    return Ok(());
                }
                if let Some(sub_id) = sub_id {
                    self.handle_close(session_id, sub_id).await;
                }
            }
            "AUTH" => {
                if !self.check_rate_limit(&ip) {
                    // Answer with a refused OK so the client knows to retry
                    // rather than sit unauthenticated behind a silent notice.
                    match arr[1].get("id").and_then(|v| v.as_str()) {
                        Some(id) => Self::send_ok(&ws, id, false, "rate-limited: slow down"),
                        None => Self::send_notice(&ws, "rate limit exceeded"),
                    }
                    return Ok(());
                }
                let auth_event: NostrEvent = match serde_json::from_value(arr[1].clone()) {
                    Ok(e) => e,
                    Err(_) => {
                        Self::send_notice(&ws, "Invalid auth event");
                        return Ok(());
                    }
                };
                self.handle_auth(session_id, &ws, auth_event).await;
            }
            "COUNT" => {
                let sub_id = match arr[1].as_str().filter(|s| sub_id_ok(s)) {
                    Some(s) => s.to_string(),
                    None => {
                        Self::send_notice(&ws, "Invalid subscription ID");
                        return Ok(());
                    }
                };
                let filters: Vec<filter::NostrFilter> = arr[2..]
                    .iter()
                    .filter_map(|v| serde_json::from_value(v.clone()).ok())
                    .collect();
                if filters.len() > MAX_FILTERS {
                    Self::send_notice(&ws, "too many filters (max 10)");
                    return Ok(());
                }
                self.handle_count(session_id, &ip, &ws, &sub_id, filters)
                    .await;
            }
            "TOPIC-GROUPS" => {
                let Some(id) = arr.get(1).and_then(|v| v.as_str()).filter(|s| sub_id_ok(s)) else {
                    Self::send_notice(&ws, "Invalid request ID");
                    return Ok(());
                };
                self.handle_groups(
                    session_id,
                    &ip,
                    &ws,
                    id,
                    arr.get(2).unwrap_or(&serde_json::Value::Null),
                )
                .await;
            }
            "SECTION-VISITORS" => {
                let Some(id) = arr.get(1).and_then(|v| v.as_str()).filter(|s| sub_id_ok(s)) else {
                    Self::send_notice(&ws, "Invalid subscription ID");
                    return Ok(());
                };
                self.handle_visitors(
                    session_id,
                    &ip,
                    &ws,
                    id,
                    arr.get(2).unwrap_or(&serde_json::Value::Null),
                )
                .await;
            }
            section_stats::VERB => {
                // ADR-2038: ["SECTION-STATS", <id>, {"channel": <id>}]. A
                // one-shot answer (or CLOSED), never a held subscription.
                let Some(id) = arr[1].as_str().filter(|s| sub_id_ok(s)) else {
                    Self::send_notice(&ws, "Invalid subscription ID");
                    return Ok(());
                };
                let body = arr.get(2).cloned().unwrap_or(serde_json::Value::Null);
                self.handle_section_stats(session_id, &ip, &ws, id, &body)
                    .await;
            }
            topic_page::VERB => {
                // ADR-2039: ["TOPIC-PAGE", <id>, {"channel", "root", <selector>}].
                // A one-shot answer (or CLOSED), never a held subscription.
                let Some(id) = arr[1].as_str().filter(|s| sub_id_ok(s)) else {
                    Self::send_notice(&ws, "Invalid subscription ID");
                    return Ok(());
                };
                let body = arr.get(2).cloned().unwrap_or(serde_json::Value::Null);
                self.handle_topic_page(session_id, &ip, &ws, id, &body)
                    .await;
            }
            _ => {
                Self::send_notice(&ws, &format!("Unknown message type: {msg_type}"));
            }
        }

        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        self.remove_session(&ws).await;
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        self.remove_session(&ws).await;
        Ok(())
    }

    /// Alarm handler: if no sessions remain, clear in-memory state so the DO
    /// can be evicted. If sessions exist (a new connection arrived during the
    /// timeout window), the alarm is a no-op.
    async fn alarm(&self) -> Result<Response> {
        if self.sessions.borrow().is_empty() {
            self.rate_limits.borrow_mut().clear();
            self.connection_counts.borrow_mut().clear();
            console_log!("[RelayDO] Idle timeout -- cleared in-memory state for eviction");
        }
        Response::ok("ok")
    }
}

/// Whether a CLOSE frame is processed. A CLOSE for a subscription the session
/// holds is always honoured (it only sheds load, and holdings are bounded by
/// `MAX_SUBSCRIPTIONS`); a CLOSE for an unknown id must pass the frame limiter,
/// which is consulted only then so a held-id CLOSE spends no budget.
pub(crate) fn close_admitted(
    holds_subscription: bool,
    within_budget: impl FnOnce() -> bool,
) -> bool {
    holds_subscription || within_budget()
}

/// Reserve one connection slot for `ip` if it is under `max`. The check and the
/// increment share one `&mut` borrow, so no `.await` can fall between them.
pub(crate) fn reserve_connection_slot(
    counts: &mut HashMap<String, u32>,
    ip: &str,
    max: u32,
) -> bool {
    let count = counts.get(ip).copied().unwrap_or(0);
    if count >= max {
        return false;
    }
    counts.insert(ip.to_string(), count + 1);
    true
}

/// Release a slot taken by [`reserve_connection_slot`], dropping the entry at zero.
pub(crate) fn release_connection_slot(counts: &mut HashMap<String, u32>, ip: &str) {
    match counts.get(ip).copied().unwrap_or(1) {
        0 | 1 => {
            counts.remove(ip);
        }
        n => {
            counts.insert(ip.to_string(), n - 1);
        }
    }
}

#[cfg(test)]
mod connection_slot_tests {
    use super::*;

    #[test]
    fn close_of_a_held_subscription_skips_the_limiter() {
        assert!(close_admitted(true, || panic!(
            "limiter must not be consulted"
        )));
        assert!(close_admitted(false, || true));
        assert!(!close_admitted(false, || false));
    }

    #[test]
    fn reservation_stops_at_the_cap_and_release_frees_a_slot() {
        let mut counts = HashMap::new();
        assert!(reserve_connection_slot(&mut counts, "1.1.1.1", 2));
        assert!(reserve_connection_slot(&mut counts, "1.1.1.1", 2));
        assert!(!reserve_connection_slot(&mut counts, "1.1.1.1", 2));
        // Another address has its own budget.
        assert!(reserve_connection_slot(&mut counts, "2.2.2.2", 2));
        release_connection_slot(&mut counts, "1.1.1.1");
        assert!(reserve_connection_slot(&mut counts, "1.1.1.1", 2));
    }

    #[test]
    fn release_removes_the_entry_at_zero_and_tolerates_unknown_ips() {
        let mut counts = HashMap::new();
        assert!(reserve_connection_slot(&mut counts, "1.1.1.1", 2));
        release_connection_slot(&mut counts, "1.1.1.1");
        assert!(counts.is_empty());
        release_connection_slot(&mut counts, "9.9.9.9");
        assert!(counts.is_empty());
    }
}

/// NIP-01/NIP-11: subscription ids are 1..=64 bytes (`max_subid_length` in
/// our NIP-11 document). Longer ids were accepted and copied into session
/// state, pending-REQ keys and persisted subscription records.
pub(crate) fn sub_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64
}

#[cfg(test)]
mod sub_id_tests {
    use super::sub_id_ok;

    #[test]
    fn sub_ids_are_one_to_sixty_four_bytes() {
        assert!(sub_id_ok("a"));
        assert!(sub_id_ok(&"x".repeat(64)));
        assert!(!sub_id_ok(""));
        assert!(!sub_id_ok(&"x".repeat(65)));
    }
}
