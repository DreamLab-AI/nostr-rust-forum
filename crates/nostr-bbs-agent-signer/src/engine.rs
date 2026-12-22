//! The signer itself: one message in, at most one message out, no network.
//!
//! [`Engine::receive`] takes a kind-24133 event as a relay delivered it and
//! returns the event to send back, if any. [`Engine::poll`] acts on the
//! owner's answers. The caller supplies the time, so every rule can be tested
//! without waiting.
//!
//! The order of checks is part of the design: a stranger's message is dropped
//! before it is decrypted; a revoked client is refused before its request is
//! read; the audit entry is on disk before a signature leaves.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use nostr_bbs_core::event::compute_event_id;
use nostr_bbs_core::{NostrEvent, UnsignedEvent};
use serde::Deserialize;

use crate::approvals::{self, Decision, Signed, Waiting};
use crate::audit::{self, AuditLog, Entry, Verdict};
use crate::clients::{self, Client};
use crate::files::{self, Lock};
use crate::keys::AgentKeys;
use crate::policy::{Draft, Permit, Policy, Refusal, KIND_RELAY_AUTH};
use crate::protocol::{self, Request, Response};
use crate::Error;

const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
/// Messages read from one client in a minute.
const CLIENT_MESSAGES_PER_MINUTE: usize = 60;
/// Log lines written about strangers in a minute.
const STRANGER_LINES_PER_MINUTE: usize = 10;
/// Requests one client may have waiting.
const MAX_WAITING_PER_CLIENT: usize = 20;
/// Answers remembered for a repeated request id.
const REMEMBERED: usize = 256;

/// `sign_event`'s parameter. `pubkey` and `id` are checked, never used.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    kind: u64,
    created_at: u64,
    tags: Vec<Vec<String>>,
    content: String,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

/// At most `max` hits in any `window` seconds.
struct Budget {
    max: usize,
    window: u64,
    hits: VecDeque<u64>,
}

impl Budget {
    fn new(max: usize, window: u64) -> Self {
        Self {
            max,
            window,
            hits: VecDeque::new(),
        }
    }

    fn has_room(&mut self, now: u64) -> bool {
        while self
            .hits
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= self.window)
        {
            self.hits.pop_front();
        }
        self.hits.len() < self.max
    }

    fn take(&mut self, now: u64) -> bool {
        let room = self.has_room(now);
        if room {
            self.hits.push_back(now);
        }
        room
    }
}

struct Remembered {
    client: String,
    request: Request,
    response: Response,
}

/// How one request ended.
enum Outcome {
    /// Answer now.
    Reply(Response),
    /// Say nothing yet; the request waits for the owner.
    Wait,
}

/// The signer's state.
pub struct Engine {
    state_dir: PathBuf,
    policy: Policy,
    keys: AgentKeys,
    audit: AuditLog,
    posts: [Budget; 3],
    sign_ins: Budget,
    strangers: Budget,
    messages: HashMap<String, Budget>,
    seen: HashSet<String>,
    seen_order: VecDeque<(u64, String)>,
    remembered: VecDeque<Remembered>,
    _running: Lock,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("state_dir", &self.state_dir)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// The lock a running signer holds in its state directory.
pub const RUNNING_LOCK: &str = "running.lock";

impl Engine {
    /// Start a signer over `state_dir`. Rate limits carry over from the log.
    ///
    /// # Errors
    ///
    /// If the key is not the one the policy names, another signer runs over
    /// this directory, the directory is open to others, or the log is
    /// unusable.
    pub fn start(
        state_dir: &Path,
        policy: Policy,
        keys: AgentKeys,
        now: u64,
    ) -> Result<Self, Error> {
        files::check_private_dir(state_dir)?;
        if keys.agent_pubkey() != policy.agent_pubkey {
            return Err(Error::Invalid(format!(
                "the key file holds {}, but the policy names {}",
                keys.agent_pubkey(),
                policy.agent_pubkey
            )));
        }
        let running = Lock::attempt(&state_dir.join(RUNNING_LOCK))?.ok_or_else(|| {
            Error::Invalid(format!(
                "another signer is running over {}",
                state_dir.display()
            ))
        })?;
        approvals::prepare(state_dir)?;
        let rate = &policy.rate;
        let mut posts = [
            Budget::new(rate.per_minute, MINUTE),
            Budget::new(rate.per_hour, HOUR),
            Budget::new(rate.per_day, DAY),
        ];
        let mut sign_ins = Budget::new(rate.auth_per_hour, HOUR);
        let (entries, _) = audit::read(state_dir)?;
        for entry in entries.iter().filter(|e| e.verdict == Verdict::Signed) {
            if entry.kind == Some(KIND_RELAY_AUTH) {
                sign_ins.hits.push_back(entry.at);
            } else {
                posts.iter_mut().for_each(|b| b.hits.push_back(entry.at));
            }
        }
        approvals::prune_signed(state_dir, policy.limits.duplicate_window_secs, now);
        let mut audit = AuditLog::open(state_dir)?;
        audit.append(&Entry::new(now, Verdict::Started))?;
        Ok(Self {
            state_dir: state_dir.to_owned(),
            policy,
            keys,
            audit,
            posts,
            sign_ins,
            strangers: Budget::new(STRANGER_LINES_PER_MINUTE, MINUTE),
            messages: HashMap::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            remembered: VecDeque::new(),
            _running: running,
        })
    }

    /// The policy in force. It is read once, at start.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The key NIP-46 messages must be addressed to.
    pub fn transport_pubkey(&self) -> &str {
        self.keys.transport().pubkey()
    }

    pub(crate) fn transport_key(&self) -> &crate::keys::TransportKey {
        self.keys.transport()
    }

    /// Note a clean stop in the log.
    ///
    /// # Errors
    ///
    /// If the log cannot be written.
    pub fn stop(mut self, now: u64) -> Result<(), Error> {
        self.audit.append(&Entry::new(now, Verdict::Stopped))
    }

    /// Handle one event from a relay. Returns the event to send back.
    pub fn receive(&mut self, event: &NostrEvent, now: u64) -> Option<NostrEvent> {
        protocol::check_envelope(event, self.keys.transport().pubkey(), now).ok()?;
        let client = match clients::load(&self.state_dir) {
            Ok(list) => list.into_iter().find(|c| c.pubkey == event.pubkey),
            Err(e) => {
                // Without the list nobody is authorised.
                eprintln!("client list: {e}");
                return None;
            }
        };
        let Some(client) = client else {
            if self.strangers.take(now) {
                self.note_dropped(&event.pubkey, None, "unknown_client", now);
            }
            return None;
        };
        // Remembered for listed clients only, so strangers cannot fill it.
        if !self.first_sight(&event.id, now) {
            return None;
        }
        let budget = self
            .messages
            .entry(client.pubkey.clone())
            .or_insert_with(|| Budget::new(CLIENT_MESSAGES_PER_MINUTE, MINUTE));
        if !budget.take(now) {
            if self.strangers.take(now) {
                self.note_dropped(&client.pubkey, Some(&client.name), "too_many_messages", now);
            }
            return None;
        }
        let request: Request = match protocol::open(event, self.keys.transport()) {
            Ok(request) => request,
            Err(why) => {
                self.note_dropped(&client.pubkey, Some(&client.name), why, now);
                return None;
            }
        };
        if !protocol::usable_id(&request.id) {
            self.note_dropped(
                &client.pubkey,
                Some(&client.name),
                "unusable request id",
                now,
            );
            return None;
        }
        let response = self.answer(&client, request, now)?;
        self.sealed(&response, &client.pubkey, now)
    }

    /// Act on the owner's answers and on requests that waited too long.
    /// Returns the events to send.
    pub fn poll(&mut self, now: u64) -> Vec<NostrEvent> {
        let waiting = match approvals::list(&self.state_dir) {
            Ok(waiting) => waiting,
            Err(e) => {
                eprintln!("waiting requests: {e}");
                return Vec::new();
            }
        };
        waiting
            .into_iter()
            .filter_map(|item| {
                let response = self.settle(&item, now)?;
                approvals::remove(&self.state_dir, &item.id);
                self.sealed(&response, &item.client, now)
            })
            .collect()
    }

    fn sealed(&self, response: &Response, to: &str, now: u64) -> Option<NostrEvent> {
        protocol::seal(response, to, self.keys.transport(), now)
            .map_err(|e| eprintln!("could not seal a response: {e}"))
            .ok()
    }

    fn first_sight(&mut self, id: &str, now: u64) -> bool {
        // A message is refused as stale after one window either side of now.
        while self
            .seen_order
            .front()
            .is_some_and(|(at, _)| now.saturating_sub(*at) > 2 * protocol::MESSAGE_WINDOW_SECS)
        {
            if let Some((_, old)) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
        let new = self.seen.insert(id.to_owned());
        if new {
            self.seen_order.push_back((now, id.to_owned()));
        }
        new
    }

    fn note_dropped(&mut self, pubkey: &str, name: Option<&str>, why: &str, now: u64) {
        let mut entry = Entry::new(now, Verdict::Dropped);
        entry.client = Some(pubkey.to_owned());
        entry.client_name = name.map(str::to_owned);
        entry.reason = Some(why.to_owned());
        if let Err(e) = self.audit.append(&entry) {
            eprintln!("audit log: {e}");
        }
    }

    fn answer(&mut self, client: &Client, request: Request, now: u64) -> Option<Response> {
        let mut entry = Entry::new(now, Verdict::Answered);
        entry.client = Some(client.pubkey.clone());
        entry.client_name = Some(client.name.clone());
        entry.method = Some(loggable_method(&request.method));
        entry.request_id = Some(request.id.clone());

        let outcome = self.decide(client, &request, &mut entry, now);
        let response = match outcome {
            Ok(Outcome::Reply(response)) => response,
            Ok(Outcome::Wait) => return None,
            Err(refusal) => {
                entry.verdict = Verdict::Refused;
                entry.reason = Some(refusal.to_string());
                Response::error(&request.id, refusal.to_string())
            }
        };
        // `sign_now` wrote its own entry before it released the signature.
        if entry.verdict != Verdict::Signed {
            if let Err(e) = self.audit.append(&entry) {
                eprintln!("audit log: {e}");
                return Some(Response::error(&request.id, log_unavailable().to_string()));
            }
        }
        if entry.verdict != Verdict::Repeated {
            if self.remembered.len() == REMEMBERED {
                self.remembered.pop_front();
            }
            self.remembered.push_back(Remembered {
                client: client.pubkey.clone(),
                request,
                response: response.clone(),
            });
        }
        Some(response)
    }

    fn decide(
        &mut self,
        client: &Client,
        request: &Request,
        entry: &mut Entry,
        now: u64,
    ) -> Result<Outcome, Refusal> {
        active(client, now)?;
        if let Some(old) = self
            .remembered
            .iter()
            .find(|r| r.client == client.pubkey && r.request.id == request.id)
        {
            if old.request != *request {
                return Err(request_id_reused());
            }
            entry.verdict = Verdict::Repeated;
            return Ok(Outcome::Reply(old.response.clone()));
        }
        if request.method == "connect" {
            return self
                .connect(client, request, now)
                .map(|()| Outcome::Reply(Response::ok(&request.id, "ack")));
        }
        if client.connected_at.is_none() {
            return Err(Refusal::new("not_connected", "send connect first"));
        }
        let result = match request.method.as_str() {
            "ping" => "pong".to_owned(),
            "get_public_key" => self.keys.agent_pubkey().to_owned(),
            "switch_relays" => serde_json::to_string(&self.policy.transport_relays)
                .map_err(|_| Refusal::new("internal", "could not list the relays"))?,
            "logout" => {
                clients::update(&self.state_dir, |list| {
                    if let Some(c) = list.iter_mut().find(|c| c.pubkey == client.pubkey) {
                        c.connected_at = None;
                    }
                    Ok(())
                })
                .map_err(|_| Refusal::new("internal", "could not write the client list"))?;
                "ack".to_owned()
            }
            "sign_event" => return self.sign_event(client, request, entry, now),
            _ => {
                return Err(Refusal::new(
                    "method_not_allowed",
                    "this signer does not offer that method",
                ))
            }
        };
        Ok(Outcome::Reply(Response::ok(&request.id, result)))
    }

    fn connect(&self, client: &Client, request: &Request, now: u64) -> Result<(), Refusal> {
        if request.params.first().map(String::as_str) != Some(self.keys.transport().pubkey()) {
            return Err(Refusal::new("wrong_signer", "connect names another signer"));
        }
        let secret = request.params.get(1).filter(|s| !s.is_empty());
        let Some(secret) = secret else {
            // Its key is authorised and it proved the secret before.
            return if client.connected_at.is_some() {
                Ok(())
            } else {
                Err(Refusal::new(
                    "secret_required",
                    "connect needs the connection secret",
                ))
            };
        };
        let offered = clients::secret_digest(secret);
        // Checked and spent under the lock, so a secret works once.
        let spent = clients::update(&self.state_dir, |list| {
            let found = list.iter_mut().find(|c| {
                c.pubkey == client.pubkey
                    && c.revoked_at.is_none()
                    && c.secret_sha256.as_deref() == Some(offered.as_str())
            });
            Ok(found.map(|c| {
                c.secret_sha256 = None;
                c.connected_at = Some(now);
            }))
        })
        .map_err(|_| Refusal::new("internal", "could not write the client list"))?;
        spent.ok_or_else(|| {
            Refusal::new(
                "bad_secret",
                "the connection secret is wrong or already used",
            )
        })
    }

    fn sign_event(
        &mut self,
        client: &Client,
        request: &Request,
        entry: &mut Entry,
        now: u64,
    ) -> Result<Outcome, Refusal> {
        let [param] = request.params.as_slice() else {
            return Err(Refusal::new("malformed", "sign_event takes one event"));
        };
        let template: Template = serde_json::from_str(param)
            .map_err(|_| Refusal::new("malformed", "the event is not a plain event template"))?;
        entry.kind = Some(template.kind);
        if template
            .pubkey
            .as_deref()
            .is_some_and(|p| p != self.keys.agent_pubkey())
        {
            return Err(Refusal::new(
                "wrong_author",
                "the event names another author",
            ));
        }
        let draft = Draft {
            kind: template.kind,
            created_at: template.created_at,
            tags: template.tags,
            content: template.content,
        };
        let id = hex::encode(compute_event_id(&self.unsigned(&draft)));
        entry.event_id = Some(id.clone());
        if template.id.as_deref().is_some_and(|claimed| claimed != id) {
            return Err(Refusal::new(
                "id_mismatch",
                "the event's id is not the hash of its contents",
            ));
        }
        let permit = self.policy.evaluate(&draft, &client.grant, now)?;
        entry.zone = zone_of(&permit);
        if permit == Permit::RelayAuth {
            return self
                .sign_now(&draft, client, &request.id, entry, now)
                .map(Outcome::Reply);
        }

        let digest = approvals::draft_digest(&draft).map_err(internal)?;
        if let Some(response) = self.already_signed(&digest, client, &request.id, entry, now)? {
            return Ok(Outcome::Reply(response));
        }
        let waiting = approvals::list(&self.state_dir).map_err(internal)?;
        for mut item in waiting.iter().cloned() {
            if approvals::draft_digest(&item.draft).map_err(internal)? != digest {
                if item.client == client.pubkey && item.request_id == request.id {
                    return Err(request_id_reused());
                }
                continue;
            }
            if item.client != client.pubkey {
                return Err(duplicate());
            }
            // The same client asks again: answer its latest request.
            if item.request_id != request.id {
                item.request_id.clone_from(&request.id);
                approvals::save(&self.state_dir, &item).map_err(internal)?;
            }
            return Ok(Outcome::Wait);
        }
        self.check_rate(now)?;
        if !permit.needs_approval() {
            return self
                .sign_now(&draft, client, &request.id, entry, now)
                .map(Outcome::Reply);
        }
        if waiting.iter().filter(|w| w.client == client.pubkey).count() >= MAX_WAITING_PER_CLIENT {
            return Err(Refusal::new(
                "queue_full",
                "too many requests from this client are waiting",
            ));
        }
        entry.verdict = Verdict::Queued;
        self.audit.append(entry).map_err(|_| log_unavailable())?;
        approvals::save(
            &self.state_dir,
            &Waiting {
                id,
                client: client.pubkey.clone(),
                request_id: request.id.clone(),
                draft,
                zone: entry.zone.clone(),
                queued_at: now,
            },
        )
        .map_err(internal)?;
        Ok(Outcome::Wait)
    }

    /// `None` leaves the item waiting.
    fn settle(&mut self, item: &Waiting, now: u64) -> Option<Response> {
        let decision = approvals::decision(&self.state_dir, &item.id);
        let lapsed = now.saturating_sub(item.queued_at) >= self.policy.approval_timeout_secs;
        let mut entry = Entry::new(now, Verdict::Refused);
        entry.client = Some(item.client.clone());
        entry.method = Some("sign_event".into());
        entry.request_id = Some(item.request_id.clone());
        entry.kind = Some(item.draft.kind);
        entry.zone.clone_from(&item.zone);
        entry.event_id = Some(item.id.clone());

        let refusal = match decision {
            Some(Decision::Deny) => {
                entry.verdict = Verdict::Denied;
                Refusal::new("denied", "the owner turned this down")
            }
            Some(Decision::Approve) => match self.sign_approved(item, &mut entry, now) {
                Ok(response) => {
                    if entry.verdict == Verdict::Repeated {
                        self.audit.append(&entry).ok()?;
                    }
                    return Some(response);
                }
                // Approved, but the minute is full: it goes out when there is room.
                Err(r) if r.code == "rate_limited" || r.code == "log_unavailable" => return None,
                Err(r) => r,
            },
            None if lapsed => {
                entry.verdict = Verdict::Expired;
                Refusal::new("approval_expired", "nobody approved this in time")
            }
            None => return None,
        };
        entry.reason = Some(refusal.to_string());
        self.audit.append(&entry).ok()?;
        Some(Response::error(&item.request_id, refusal.to_string()))
    }

    /// Sign an approved request. Everything is judged again, because the
    /// client may have been revoked or the policy changed while it waited.
    fn sign_approved(
        &mut self,
        item: &Waiting,
        entry: &mut Entry,
        now: u64,
    ) -> Result<Response, Refusal> {
        let client = clients::load(&self.state_dir)
            .map_err(internal)?
            .into_iter()
            .find(|c| c.pubkey == item.client)
            .ok_or_else(|| Refusal::new("client_removed", "the client is no longer listed"))?;
        entry.client_name = Some(client.name.clone());
        active(&client, now)?;
        // The owner read this file's text; make sure it is still that text.
        if hex::encode(compute_event_id(&self.unsigned(&item.draft))) != item.id {
            return Err(Refusal::new(
                "id_mismatch",
                "the waiting request was changed",
            ));
        }
        let digest = approvals::draft_digest(&item.draft).map_err(internal)?;
        if let Some(r) = self.already_signed(&digest, &client, &item.request_id, entry, now)? {
            return Ok(r);
        }
        let mut draft = item.draft.clone();
        if let Err(r) = self.policy.evaluate(&draft, &client.grant, now) {
            if r.code != "created_at_out_of_range" {
                return Err(r);
            }
            // It waited past the time bound: date it when it is signed.
            draft.created_at = now;
            self.policy.evaluate(&draft, &client.grant, now)?;
        }
        self.check_rate(now)?;
        entry.approved_as = Some(item.id.clone());
        self.sign_now(&draft, &client, &item.request_id, entry, now)
    }

    fn already_signed(
        &self,
        digest: &str,
        client: &Client,
        request_id: &str,
        entry: &mut Entry,
        now: u64,
    ) -> Result<Option<Response>, Refusal> {
        let window = self.policy.limits.duplicate_window_secs;
        let Some(signed) =
            approvals::find_signed(&self.state_dir, digest, window, now).map_err(internal)?
        else {
            return Ok(None);
        };
        if signed.client != client.pubkey {
            return Err(duplicate());
        }
        entry.verdict = Verdict::Repeated;
        entry.event_id = Some(signed.event.id.clone());
        let text = serde_json::to_string(&signed.event).map_err(|_| duplicate())?;
        Ok(Some(Response::ok(request_id, text)))
    }

    fn check_rate(&mut self, now: u64) -> Result<(), Refusal> {
        if self.posts.iter_mut().all(|b| b.has_room(now)) {
            Ok(())
        } else {
            Err(Refusal::new("rate_limited", "the posting limit is reached"))
        }
    }

    fn unsigned(&self, draft: &Draft) -> UnsignedEvent {
        UnsignedEvent {
            pubkey: self.keys.agent_pubkey().to_owned(),
            created_at: draft.created_at,
            kind: draft.kind,
            tags: draft.tags.clone(),
            content: draft.content.clone(),
        }
    }

    /// The only place an agent signature is made.
    fn sign_now(
        &mut self,
        draft: &Draft,
        client: &Client,
        request_id: &str,
        entry: &mut Entry,
        now: u64,
    ) -> Result<Response, Refusal> {
        let sign_in = draft.kind == KIND_RELAY_AUTH;
        if sign_in && !self.sign_ins.has_room(now) {
            return Err(Refusal::new("rate_limited", "the sign-in limit is reached"));
        }
        let event = self
            .keys
            .sign(self.unsigned(draft))
            .map_err(|_| Refusal::new("internal", "signing failed"))?;
        let text = serde_json::to_string(&event)
            .map_err(|_| Refusal::new("internal", "could not write the event"))?;
        let mut line = entry.clone();
        line.verdict = Verdict::Signed;
        line.event_id = Some(event.id.clone());
        self.audit.append(&line).map_err(|_| log_unavailable())?;
        *entry = line;
        if sign_in {
            self.sign_ins.hits.push_back(now);
            return Ok(Response::ok(request_id, text));
        }
        self.posts.iter_mut().for_each(|b| b.hits.push_back(now));
        let window = self.policy.limits.duplicate_window_secs;
        approvals::prune_signed(&self.state_dir, window, now);
        let kept = approvals::draft_digest(draft).and_then(|digest| {
            approvals::keep_signed(
                &self.state_dir,
                &digest,
                &Signed {
                    client: client.pubkey.clone(),
                    signed_at: now,
                    event,
                },
            )
        });
        if let Err(e) = kept {
            eprintln!("the signed event was not kept, so a repeat would be signed again: {e}");
        }
        Ok(Response::ok(request_id, text))
    }
}

fn active(client: &Client, now: u64) -> Result<(), Refusal> {
    match client.state(now) {
        "revoked" => Err(Refusal::new("client_revoked", "this client was revoked")),
        "expired" => Err(Refusal::new(
            "client_expired",
            "this client's permission has ended",
        )),
        _ => Ok(()),
    }
}

fn zone_of(permit: &Permit) -> Option<String> {
    match permit {
        Permit::Post { zone, .. } => Some(zone.clone()),
        _ => None,
    }
}

fn request_id_reused() -> Refusal {
    Refusal::new(
        "request_id_reused",
        "this request id was used for a different request",
    )
}

fn duplicate() -> Refusal {
    Refusal::new("duplicate", "another client already asked for this post")
}

fn log_unavailable() -> Refusal {
    Refusal::new("log_unavailable", "the audit log could not be written")
}

fn internal(e: Error) -> Refusal {
    eprintln!("state directory: {e}");
    Refusal::new("internal", "the signer could not use its state directory")
}

/// A method name safe to log: a stranger chooses it.
fn loggable_method(method: &str) -> String {
    let plain = method.len() <= 32
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if plain { method } else { "(unprintable)" }.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{self, TransportKey};
    use crate::policy::Grant;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn no_signature_leaves_when_the_log_cannot_be_written() {
        let dir = tempfile::tempdir().expect("directory");
        let state = dir.path().join("state");
        files::create_private_dir(&state).expect("state");
        let secret = nostr::key::Keys::generate().secret_key().clone();
        let transport = keys::install(&state, &secret, "only for this test", 4).expect("install");
        let section = "11".repeat(32);
        let policy = Policy::parse(&format!(
            "version = 1\nagent_pubkey = '{}'\ntransport_relays = ['ws://127.0.0.1:1']\n\
             approval = 'automatic'\n[[zone]]\nname = 's'\nchannel = '{section}'\n",
            keys::public_key_of(&secret)
        ))
        .expect("policy");
        let client = TransportKey::generate().expect("key");
        clients::add(
            &state,
            &policy,
            &transport,
            clients::NewClient {
                name: "c".into(),
                pubkey: client.pubkey().into(),
                grant: Grant::default(),
                expires_at: None,
            },
            NOW,
        )
        .expect("add");
        clients::update(&state, |list| {
            list[0].connected_at = Some(NOW);
            Ok(())
        })
        .expect("connect");
        let keys = AgentKeys::open(&state, "only for this test").expect("unlock");
        let mut engine = Engine::start(&state, policy, keys, NOW).expect("start");
        let e = |id: &str, marker: &str| {
            vec!["e".into(), id.to_owned(), String::new(), marker.to_owned()]
        };
        let draft = Draft {
            kind: 42,
            created_at: NOW,
            tags: vec![e(&section, "root"), e(&"22".repeat(32), "reply")],
            content: "hello".into(),
        };
        let ask = |engine: &mut Engine, id: &str| -> Response {
            let request = Request {
                id: id.into(),
                method: "sign_event".into(),
                params: vec![serde_json::to_string(&draft).expect("json")],
            };
            let event = protocol::seal(&request, &transport, &client, NOW).expect("seal");
            let answer = engine.receive(&event, NOW).expect("answer");
            protocol::open(&answer, &client).expect("open")
        };
        engine.audit.make_unwritable();
        let refused = ask(&mut engine, "1");
        assert_eq!(refused.result, None);
        assert!(refused.error.expect("error").starts_with("log_unavailable"));
        // Nothing was kept that a later request could be given either.
        assert_eq!(
            std::fs::read_dir(state.join("signed"))
                .expect("dir")
                .count(),
            0
        );
        engine.audit = AuditLog::open(&state).expect("log");
        assert!(ask(&mut engine, "2").result.is_some(), "it recovers");
    }
}
