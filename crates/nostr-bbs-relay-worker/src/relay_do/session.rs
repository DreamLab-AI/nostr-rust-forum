//! Session management for the Nostr relay Durable Object.
//!
//! Handles WebSocket session lifecycle: finding sessions by WebSocket reference,
//! recovering sessions after DO hibernation (including subscriptions and auth
//! state from DO transactional storage), removing sessions on disconnect,
//! and idle timeout scheduling.

use std::collections::HashMap;

use wasm_bindgen::JsValue;
use worker::*;

use super::filter::NostrFilter;
use super::{NostrRelayDO, SESSION_ID_MARK_KEY};

// ---------------------------------------------------------------------------
// Session state per WebSocket connection
// ---------------------------------------------------------------------------

pub(crate) struct SessionInfo {
    pub ws: WebSocket,
    pub ip: String,
    pub subscriptions: HashMap<String, Vec<NostrFilter>>,
    /// NIP-42: Authenticated pubkey (set after successful AUTH).
    pub authed_pubkey: Option<String>,
    /// NIP-42: Challenge string sent to client on connect.
    pub challenge: String,
}

/// Whoever is signed in on the connection `id`.
pub(crate) fn signed_in_on(sessions: &HashMap<u64, SessionInfo>, id: u64) -> Option<String> {
    sessions.get(&id).and_then(|s| s.authed_pubkey.clone())
}

// ---------------------------------------------------------------------------
// Session management methods on NostrRelayDO
// ---------------------------------------------------------------------------

/// Idle timeout: evict DO from memory if no sessions for 60 seconds.
/// Cloudflare bills per-wall-clock-second, so keeping an empty DO alive
/// burns money for zero utility.
const IDLE_TIMEOUT_MS: i64 = 60_000;

impl NostrRelayDO {
    pub(crate) fn find_session_id(&self, ws: &WebSocket) -> Option<u64> {
        let target: &JsValue = ws.as_ref();
        let sessions = self.sessions.borrow();
        for (id, session) in sessions.iter() {
            let candidate: &JsValue = session.ws.as_ref();
            if target.loose_eq(candidate) {
                return Some(*id);
            }
        }
        None
    }

    /// Recover a session after the DO woke from hibernation.
    ///
    /// When the Durable Object hibernates, in-memory state (sessions, rate
    /// limits) is lost. The runtime preserves WebSocket connections and their
    /// tags. This method reads the tags attached during `accept_websocket_with_tags`
    /// to reconstruct session entries, then restores subscriptions and auth
    /// state from DO transactional storage so that event broadcasting and
    /// authenticated operations continue working across hibernation boundaries.
    ///
    /// Lints:
    /// - `map_entry`: whether to insert depends on async storage loads that
    ///   must run between the `contains_key` check and the `insert`, so the
    ///   `Entry` API (which wants both computed up front) doesn't fit.
    ///
    /// Borrow discipline: the DO runs single-threaded in a V8 isolate, so
    /// there is no *concurrent* borrow hazard, but an `.await` still yields
    /// to the executor and can let a re-entrant call reach `self.sessions`
    /// before this call resumes. Holding a `RefMut` across an `.await` would
    /// make that reentry panic (`RefCell` already borrowed) or observe a
    /// half-updated map. So every `sessions` borrow here is scoped to end
    /// before the next `.await` -- check-and-release, `.await` the storage
    /// load while unborrowed, then re-borrow (re-checking) to apply it.
    #[allow(clippy::map_entry)]
    pub(crate) async fn recover_session(&self, ws: &WebSocket) -> u64 {
        let (recovered_id, recovered_ip) = session_tags(&self.state.get_tags(ws));

        let session_id = recovered_id.unwrap_or_else(|| {
            let mut next = self.next_session_id.borrow_mut();
            let id = *next;
            *next += 1;
            id
        });

        // Ensure next_session_id stays ahead of recovered IDs
        {
            let mut next = self.next_session_id.borrow_mut();
            *next = next_session_id_after(*next, session_id);
        }

        let storage = self.state.storage();

        // NIP-42 across hibernation: the challenge issued to this session at
        // connect time was persisted to DO storage (`ws_chal:{id}`). RESTORE it
        // so a client that connected — but had not yet authed — before the DO
        // hibernated can still answer its ORIGINAL challenge. Minting a fresh
        // one here (as the code previously did) left that client answering an
        // old challenge the recovered session no longer knew, so its AUTH failed
        // "challenge mismatch" forever. If no persisted challenge is found we
        // mint a new one AND re-send AUTH so the client answers the new value.
        let persisted_challenge = Self::load_challenge(&storage, session_id).await;
        let (challenge, reissue_challenge) = recovered_challenge(persisted_challenge, session_id);
        if reissue_challenge {
            Self::persist_challenge(&storage, session_id, &challenge).await;
            Self::send_auth(ws, &challenge);
        }

        // Also recover any other connected WebSockets we've lost track of.
        self.recover_untracked_sessions().await;

        // If the current WS wasn't covered by the get_websockets loop
        // (shouldn't happen, but be safe), insert it.
        let current_tracked = self.sessions.borrow().contains_key(&session_id);
        if !current_tracked {
            let subscriptions = Self::load_subscriptions(&storage, session_id).await;
            let authed_pubkey = Self::load_auth(&storage, session_id).await;

            let mut sessions = self.sessions.borrow_mut();
            if !sessions.contains_key(&session_id) {
                sessions.insert(
                    session_id,
                    SessionInfo {
                        ws: ws.clone(),
                        ip: recovered_ip,
                        subscriptions,
                        authed_pubkey,
                        challenge,
                    },
                );
            }
        }

        let (total, sub_count, auth_count) = {
            let sessions = self.sessions.borrow();
            let sub_count: usize = sessions.values().map(|s| s.subscriptions.len()).sum();
            let auth_count = sessions
                .values()
                .filter(|s| s.authed_pubkey.is_some())
                .count();
            (sessions.len(), sub_count, auth_count)
        };
        console_log!(
            "[RelayDO] Recovered {} session(s) from hibernation (active: #{}, {} subs, {} authed)",
            total,
            session_id,
            sub_count,
            auth_count,
        );

        session_id
    }

    /// Bring every hibernated WebSocket this DO still holds back into the
    /// in-memory `sessions` map, restoring its subscriptions, AUTH state and
    /// NIP-42 challenge from DO storage.
    ///
    /// A DO that wakes from hibernation starts with an empty `sessions` map and
    /// `next_session_id` back at 1, while its live sockets keep their `sid:`
    /// tags. This must run before anything relies on that map, on EVERY wake
    /// path: a message on an old socket (via [`Self::recover_session`]) and a
    /// NEW connection (in `fetch`). Without it a new connection (a) is handed a
    /// session id a live socket already carries, so the two share persisted
    /// subscriptions and AUTH (the old socket can be recovered authenticated as
    /// the newcomer), and (b) publishes to an empty map, so its events are never
    /// pushed to the sleeping subscribers, zone-key grants included.
    ///
    /// `map_entry` is allowed for the same reason as on `recover_session`: the
    /// insert depends on storage loads awaited between the check and the insert.
    #[allow(clippy::map_entry)]
    pub(crate) async fn recover_untracked_sessions(&self) {
        let storage = self.state.storage();
        let all_ws = self.state.get_websockets();

        for other_ws in all_ws {
            let (other_sid, other_ip) = session_tags(&self.state.get_tags(&other_ws));
            let Some(sid) = other_sid else {
                continue;
            };

            // Check-and-release: no borrow held across the `.await` below.
            let already_tracked = self.sessions.borrow().contains_key(&sid);
            if already_tracked {
                continue;
            }

            // Restore this other session's NIP-42 challenge (see the primary
            // session above): reuse the persisted value so a pending AUTH still
            // validates, else mint + persist + re-issue AUTH on its socket.
            let persisted_ch = Self::load_challenge(&storage, sid).await;
            let (ch, reissue) = recovered_challenge(persisted_ch, sid);
            if reissue {
                Self::persist_challenge(&storage, sid, &ch).await;
                Self::send_auth(&other_ws, &ch);
            }

            // Restore subscriptions and auth state from DO storage. The
            // `sessions` RefCell is not borrowed while these await.
            let subscriptions = Self::load_subscriptions(&storage, sid).await;
            let authed_pubkey = Self::load_auth(&storage, sid).await;

            // Re-borrow to apply; re-check in case a re-entrant call raced
            // ahead and inserted this sid while we were awaiting storage.
            {
                let mut sessions = self.sessions.borrow_mut();
                if !sessions.contains_key(&sid) {
                    sessions.insert(
                        sid,
                        SessionInfo {
                            ws: other_ws,
                            ip: other_ip,
                            subscriptions,
                            authed_pubkey,
                            challenge: ch,
                        },
                    );
                }
            }

            let mut next = self.next_session_id.borrow_mut();
            *next = next_session_id_after(*next, sid);
        }
    }

    /// Load persisted subscriptions for a session from DO transactional storage.
    async fn load_subscriptions(
        storage: &worker::durable::Storage,
        session_id: u64,
    ) -> HashMap<String, Vec<NostrFilter>> {
        let key = format!("ws_sub:{session_id}");
        match storage.get::<String>(&key).await {
            Ok(Some(json)) => serde_json::from_str(&json).unwrap_or_default(),
            _ => HashMap::new(),
        }
    }

    /// Load persisted auth pubkey for a session from DO transactional storage.
    async fn load_auth(storage: &worker::durable::Storage, session_id: u64) -> Option<String> {
        let key = format!("ws_auth:{session_id}");
        storage.get::<String>(&key).await.unwrap_or_default()
    }

    /// Load the persisted NIP-42 challenge for a session from DO transactional
    /// storage. Returns `None` when absent (the DO never persisted it, or it was
    /// cleared on disconnect), signalling that the recovering session must mint
    /// and re-issue a fresh challenge.
    async fn load_challenge(storage: &worker::durable::Storage, session_id: u64) -> Option<String> {
        let key = format!("ws_chal:{session_id}");
        storage.get::<String>(&key).await.unwrap_or_default()
    }

    /// Persist a session's NIP-42 challenge to DO transactional storage so it
    /// survives hibernation and a pre-hibernation AUTH response still validates.
    async fn persist_challenge(
        storage: &worker::durable::Storage,
        session_id: u64,
        challenge: &str,
    ) {
        let key = format!("ws_chal:{session_id}");
        if let Err(e) = storage.put(&key, challenge.to_string()).await {
            console_log!(
                "[RelayDO] Failed to persist challenge for #{}: {:?}",
                session_id,
                e
            );
        }
    }

    /// Persist the challenge issued to a freshly-connected session (called from
    /// `fetch`). Mirrors [`save_auth`](Self::save_auth) / [`save_subscriptions`]
    /// so the AUTH handshake survives a hibernation that occurs before the client
    /// answers the challenge.
    /// Hand out a session id that is unique across the lifetime of this
    /// Durable Object, not just this isolate.
    ///
    /// `ws_auth:{id}` / `ws_sub:{id}` / `ws_challenge:{id}` rows persist in DO
    /// storage so a hibernated session can be recovered. The in-memory counter
    /// used to restart at 1 whenever the runtime rebuilt the object, so a
    /// socket that died without its rows being cleared left `ws_auth:1` behind
    /// and the next fresh isolate's first connection, still unauthenticated,
    /// was handed that identity on recovery. The counter is now seeded from a
    /// persisted high-water mark and the mark is advanced before the id is
    /// used, so an id is never re-issued while its rows might still exist.
    /// Costs one storage read on the first connection per isolate and one
    /// write per connection.
    pub(crate) async fn allocate_session_id(&self) -> u64 {
        let storage = self.state.storage();
        // First allocation in this isolate: resume from the persisted mark.
        // No RefCell borrow is held across an await.
        if *self.next_session_id.borrow() == 1 {
            if let Some(mark) = storage.get::<u64>(SESSION_ID_MARK_KEY).await.ok().flatten() {
                *self.next_session_id.borrow_mut() = next_session_id_from_mark(mark);
            }
        }
        let current = {
            let mut id = self.next_session_id.borrow_mut();
            let current = *id;
            *id += 1;
            current
        };
        // Persist BEFORE the id is used, so a crash between here and the
        // accept cannot lead to the same id being handed out again later.
        if let Err(e) = storage.put(SESSION_ID_MARK_KEY, current + 1).await {
            console_warn!("[session] failed to persist session id mark: {e}");
        }
        current
    }

    pub(crate) async fn save_challenge(&self, session_id: u64, challenge: &str) {
        Self::persist_challenge(&self.state.storage(), session_id, challenge).await;
    }

    /// Persist current subscription state for a session to DO transactional storage.
    pub(crate) async fn save_subscriptions(&self, session_id: u64) {
        let subs_json = {
            let sessions = self.sessions.borrow();
            match sessions.get(&session_id) {
                Some(session) => serde_json::to_string(&session.subscriptions).ok(),
                None => None,
            }
        };
        if let Some(json) = subs_json {
            let key = format!("ws_sub:{session_id}");
            if let Err(e) = self.state.storage().put(&key, json).await {
                console_log!(
                    "[RelayDO] Failed to persist subscriptions for #{}: {:?}",
                    session_id,
                    e
                );
            }
        }
    }

    /// Persist auth state for a session to DO transactional storage.
    pub(crate) async fn save_auth(&self, session_id: u64, pubkey: &str) {
        let key = format!("ws_auth:{session_id}");
        if let Err(e) = self.state.storage().put(&key, pubkey.to_string()).await {
            console_log!(
                "[RelayDO] Failed to persist auth for #{}: {:?}",
                session_id,
                e
            );
        }
    }

    /// Remove all persisted state for a session from DO transactional storage.
    async fn clear_session_storage(&self, session_id: u64) {
        let storage = self.state.storage();
        let _ = storage.delete(&format!("ws_sub:{session_id}")).await;
        let _ = storage.delete(&format!("ws_auth:{session_id}")).await;
        let _ = storage.delete(&format!("ws_chal:{session_id}")).await;
    }

    pub(crate) async fn remove_session(&self, ws: &WebSocket) {
        // Try find_session_id first; fall back to tag-based lookup
        let session_id_opt = self.find_session_id(ws).or_else(|| {
            let tags = self.state.get_tags(ws);
            tags.iter()
                .find_map(|t| t.strip_prefix("sid:").and_then(|s| s.parse().ok()))
        });
        if let Some(session_id) = session_id_opt {
            let ip = {
                let sessions = self.sessions.borrow();
                sessions.get(&session_id).map(|s| s.ip.clone())
            };
            self.sessions.borrow_mut().remove(&session_id);
            self.pending_reqs.borrow_mut().drop_session(session_id);

            // Clean up persisted session state from DO storage
            self.clear_session_storage(session_id).await;

            if let Some(ip) = ip {
                super::release_connection_slot(&mut self.connection_counts.borrow_mut(), &ip);
            }

            // If no sessions remain, schedule an idle timeout alarm so the
            // DO evicts itself and stops billing.
            if self.sessions.borrow().is_empty() {
                self.schedule_idle_alarm();
            }
        }
    }

    /// Schedule an alarm to evict the DO if still idle after `IDLE_TIMEOUT_MS`.
    /// The `set_alarm` JS binding fires synchronously in the Workers runtime;
    /// we intentionally drop the resulting promise/future.
    #[allow(clippy::let_underscore_future)]
    pub(crate) fn schedule_idle_alarm(&self) {
        let now = js_sys::Date::now() as i64;
        let _ = self.state.storage().set_alarm(now + IDLE_TIMEOUT_MS);
    }
}

// ---------------------------------------------------------------------------
// Mesh federation seam: SessionAuthBoundary
// ---------------------------------------------------------------------------
//
// `crate::mesh::SessionAuthBoundary` (the mesh fan-out seam) is implemented for
// `NostrRelayDO` in `mesh.rs`, reading the `sessions` map's per-session
// `authed_pubkey` this module owns and persists across hibernation. That impl
// only became meaningful once the NIP-42 AUTH gate started populating
// `authed_pubkey` (see `nip_handlers::handle_auth`): federated fan-out now never
// relays on behalf of a peer pubkey that does not hold an authenticated session
// here. The single source of `authed_pubkey` truth stays here; mesh.rs is a
// read-only consumer, so there is no second impl to keep in sync.

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The `(sid, ip)` a WebSocket was tagged with at accept time
/// (`sid:<n>`, `ip:<addr>`). Pure over the tag list.
pub(crate) fn session_tags(tags: &[String]) -> (Option<u64>, String) {
    let mut sid = None;
    let mut ip = "unknown".to_string();
    for tag in tags {
        if let Some(id) = tag.strip_prefix("sid:") {
            sid = id.parse().ok();
        } else if let Some(addr) = tag.strip_prefix("ip:") {
            ip = addr.to_string();
        }
    }
    (sid, ip)
}

/// The next session id to hand out once `seen` is known to be in use: always
/// strictly greater than every live socket's id, never lower than `next`.
pub(crate) fn next_session_id_after(next: u64, seen: u64) -> u64 {
    next.max(seen.saturating_add(1))
}

/// Decide the NIP-42 challenge for a session recovered from hibernation.
///
/// Returns `(challenge, reissue)`:
/// - `reissue == false`: the persisted challenge was restored verbatim, so a
///   client that connected before hibernation and is now answering its ORIGINAL
///   challenge validates. Do NOT re-send AUTH (that would rotate the challenge
///   and invalidate the client's in-flight response).
/// - `reissue == true`: no usable persisted challenge existed, so a fresh one
///   was minted; the caller MUST persist it and re-send AUTH so the client
///   answers the new value.
///
/// Pure over its inputs so the restore-vs-reissue decision is unit-testable
/// without a `worker::State` / DO storage.
pub(crate) fn recovered_challenge(persisted: Option<String>, session_id: u64) -> (String, bool) {
    match persisted {
        Some(c) if !c.is_empty() => (c, false),
        _ => (generate_challenge(session_id), true),
    }
}

/// Generate a unique challenge string for NIP-42 AUTH.
///
/// NIP-42 challenge unpredictability is the entire security property of the
/// AUTH handshake — a predictable challenge lets a network attacker forge an
/// AUTH response. `js_sys::Math::random()` is a non-cryptographic PRNG; this
/// implementation uses `getrandom` which on the CF Workers runtime delegates
/// to `crypto.getRandomValues` (a CSPRNG). The session id is XOR-mixed in to
/// preserve uniqueness across collisions in the unlikely event two sessions
/// observe the same 128-bit draw.
pub(crate) fn generate_challenge(session_id: u64) -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("crypto.getRandomValues unavailable");
    let r1 = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
    let r2 = u64::from_be_bytes(bytes[8..].try_into().expect("8 bytes"));
    format!("{:016x}{:016x}", r1, r2 ^ session_id)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_challenge_reuses_persisted_value() {
        // A persisted challenge must be restored verbatim with reissue=false so
        // a pre-hibernation AUTH response validates across the boundary.
        let (ch, reissue) = recovered_challenge(Some("deadbeef".to_string()), 7);
        assert_eq!(ch, "deadbeef");
        assert!(!reissue, "persisted challenge must not trigger a re-issue");
    }

    #[test]
    fn recovered_challenge_mints_when_absent() {
        // No persisted challenge => mint a fresh one and signal a re-issue.
        let (ch, reissue) = recovered_challenge(None, 42);
        assert_eq!(ch.len(), 32, "challenge is 128 bits hex-encoded");
        assert!(reissue, "absent challenge must trigger mint + re-issue");
    }

    #[test]
    fn recovered_challenge_treats_empty_as_absent() {
        // An empty stored string is not a usable challenge; treat as absent.
        let (ch, reissue) = recovered_challenge(Some(String::new()), 3);
        assert_eq!(ch.len(), 32);
        assert!(reissue);
    }

    #[test]
    fn generate_challenge_is_unique_and_sized() {
        let a = generate_challenge(1);
        let b = generate_challenge(1);
        assert_eq!(a.len(), 32);
        assert_ne!(a, b, "CSPRNG-backed challenges must differ");
    }
    #[test]
    fn session_tags_reads_sid_and_ip() {
        let tags = vec!["sid:17".to_string(), "ip:203.0.113.9".to_string()];
        assert_eq!(session_tags(&tags), (Some(17), "203.0.113.9".to_string()));
        assert_eq!(session_tags(&[]), (None, "unknown".to_string()));
        assert_eq!(session_tags(&["sid:x".to_string()]).0, None);
    }

    /// Regression: a DO woken by a NEW connection restarted ids at 1 and handed
    /// out an id a hibernated socket still carried, so both shared persisted
    /// subscriptions and AUTH. After recovery the next id clears every live one.
    #[test]
    fn next_session_id_clears_every_recovered_socket() {
        let mut next = 1; // a fresh (just woken) DO
        for live in [1u64, 5, 3] {
            next = next_session_id_after(next, live);
        }
        assert_eq!(next, 6);
        // Never moves backwards.
        assert_eq!(next_session_id_after(9, 2), 9);
        assert_eq!(next_session_id_after(u64::MAX, u64::MAX), u64::MAX);
    }
}

/// The counter value to resume from given a persisted mark. A mark below 1
/// (unwritten or corrupt) yields 1, matching a cold start.
pub(crate) fn next_session_id_from_mark(mark: u64) -> u64 {
    mark.max(1)
}

#[cfg(test)]
mod session_id_tests {
    use super::next_session_id_from_mark;

    #[test]
    fn resumes_from_the_persisted_mark_and_never_below_one() {
        assert_eq!(
            next_session_id_from_mark(0),
            1,
            "unwritten/corrupt mark is a cold start"
        );
        assert_eq!(next_session_id_from_mark(1), 1);
        // A prior isolate handed out ids up to 41 and persisted mark 42: the
        // next isolate must start at 42, so a stale `ws_auth:41` row can never
        // be matched by a new, unauthenticated connection.
        assert_eq!(next_session_id_from_mark(42), 42);
        assert_eq!(next_session_id_from_mark(u64::MAX), u64::MAX);
    }
}

/// REQs in flight between their subscription-cap check and storing their
/// subscription, one token per `(session, sub id)`.
///
/// `handle_req` awaits (the kind-1059 read set) before it stores the
/// subscription. A CLOSE for that id arriving meanwhile found nothing to
/// remove, and the REQ then stored it: an orphan that counted against the
/// 20-subscription cap for the rest of the connection. A client whose page
/// requests time out (and so CLOSE early) filled the cap this way, and every
/// later REQ was refused; a long thread was enough.
///
/// Now: `begin` before the first await; `cancel` on CLOSE (and on a newer
/// REQ reusing the id, which supersedes the token); `finish` right before
/// storing returns whether this REQ still owns the id.
#[derive(Debug, Default)]
pub(crate) struct PendingReqs {
    next: u64,
    live: HashMap<(u64, String), u64>,
}

impl PendingReqs {
    /// Start a REQ; returns its token (supersedes any pending REQ for the id).
    pub(crate) fn begin(&mut self, session_id: u64, sub_id: &str) -> u64 {
        self.next += 1;
        self.live
            .insert((session_id, sub_id.to_string()), self.next);
        self.next
    }

    /// A CLOSE for the id: any pending REQ for it must not store.
    pub(crate) fn cancel(&mut self, session_id: u64, sub_id: &str) {
        self.live.remove(&(session_id, sub_id.to_string()));
    }

    /// Whether the REQ holding `token` may store its subscription (it was
    /// neither closed nor superseded). Clears the entry either way it owns.
    pub(crate) fn finish(&mut self, session_id: u64, sub_id: &str, token: u64) -> bool {
        let key = (session_id, sub_id.to_string());
        if self.live.get(&key) == Some(&token) {
            self.live.remove(&key);
            true
        } else {
            false
        }
    }

    /// Whether a REQ for the id is in flight.
    pub(crate) fn contains(&self, session_id: u64, sub_id: &str) -> bool {
        self.live.contains_key(&(session_id, sub_id.to_string()))
    }

    /// Forget every pending REQ of a closed connection.
    pub(crate) fn drop_session(&mut self, session_id: u64) {
        self.live.retain(|(sid, _), _| *sid != session_id);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.live.len()
    }
}

#[cfg(test)]
mod pending_req_tests {
    //! The CLOSE-vs-REQ race, replayed against a subscription map the way
    //! `handle_req` / `handle_close` drive it.
    use super::PendingReqs;
    use std::collections::HashMap;

    /// `handle_req` up to its await, then `handle_close`, then the rest of
    /// `handle_req`; returns the subscriptions left.
    fn race_close_during_await(close_mid: bool) -> (usize, usize) {
        let mut pending = PendingReqs::default();
        let mut subs: HashMap<String, ()> = HashMap::new();
        let token = pending.begin(1, "page");
        // ... awaiting wrap_read_set ...
        if close_mid {
            pending.cancel(1, "page");
            subs.remove("page");
        }
        if pending.finish(1, "page", token) {
            subs.insert("page".into(), ());
        }
        (subs.len(), pending.len())
    }

    #[test]
    fn a_close_during_the_await_leaves_no_orphan() {
        assert_eq!(race_close_during_await(true), (0, 0));
    }

    #[test]
    fn without_a_close_the_subscription_is_stored_and_a_later_close_removes_it() {
        let (stored, pending) = race_close_during_await(false);
        assert_eq!((stored, pending), (1, 0));
    }

    #[test]
    fn a_newer_req_for_the_same_id_supersedes_the_older_one() {
        let mut pending = PendingReqs::default();
        let older = pending.begin(1, "s");
        let newer = pending.begin(1, "s");
        assert!(
            !pending.finish(1, "s", older),
            "the older REQ must not store"
        );
        assert!(pending.finish(1, "s", newer));
        assert_eq!(pending.len(), 0);
    }

    #[test]
    fn a_rate_limited_close_for_a_pending_id_is_still_admitted() {
        // Review item 1: the CLOSE exemption keyed on stored subscriptions
        // only; a pending id must count as held so its CLOSE cancels it.
        let mut pending = PendingReqs::default();
        let token = pending.begin(1, "page");
        let holds = pending.contains(1, "page");
        assert!(
            crate::relay_do::close_admitted(holds, || false),
            "admitted at the frame budget"
        );
        pending.cancel(1, "page");
        assert!(
            !pending.finish(1, "page", token),
            "and the REQ then stores nothing"
        );
    }

    #[test]
    fn a_refused_req_ends_an_older_pending_req_for_the_same_id() {
        // Review item 2: REQ "s" awaits; a second REQ "s" is refused with
        // CLOSED (end_sub_id cancels); the first must not store afterwards.
        let mut pending = PendingReqs::default();
        let mut subs: HashMap<String, ()> = HashMap::new();
        let first = pending.begin(1, "s");
        pending.cancel(1, "s");
        subs.remove("s");
        if pending.finish(1, "s", first) {
            subs.insert("s".into(), ());
        }
        assert!(subs.is_empty());
    }

    #[test]
    fn many_timed_out_pages_do_not_accumulate() {
        // The stall: page REQs closed by the client while still awaiting.
        let mut pending = PendingReqs::default();
        let mut subs: HashMap<String, ()> = HashMap::new();
        for i in 0..100 {
            let id = format!("page{i}");
            let t = pending.begin(7, &id);
            pending.cancel(7, &id);
            subs.remove(&id);
            if pending.finish(7, &id, t) {
                subs.insert(id, ());
            }
        }
        assert_eq!(subs.len(), 0, "the subscription count returns to 0");
        assert_eq!(pending.len(), 0);
        pending.begin(7, "x");
        pending.drop_session(7);
        assert_eq!(pending.len(), 0);
    }
}
