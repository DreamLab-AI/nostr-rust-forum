//! Requests waiting for the owner, the owner's answers, and what was signed or
//! turned down lately.
//!
//! All are small JSON files in the state directory. The signer writes a
//! waiting request. The owner's `approve` command, run as the same user, shows
//! the event exactly as it will be signed, dated then, and writes that event's
//! id beside the request. The signer computes the id again from the request it
//! stored and signs only if the two agree, so an empty or copied file approves
//! nothing. This is no defence against another process of the same user: it
//! could compute the id too. With `approve_with_passphrase` in the policy it
//! would also need the passphrase.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use nostr_bbs_core::event::compute_event_id;
use nostr_bbs_core::{verify_event_strict, NostrEvent, UnsignedEvent};

use crate::files;
use crate::keys::TransportKey;
use crate::policy::{is_hex32, Draft};
use crate::Error;

/// A request waiting for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    /// The event id as asked for. The request is found by this id.
    pub id: String,
    /// The public key that will sign.
    pub agent: String,
    /// The client's public key.
    pub client: String,
    /// The latest NIP-46 request id to answer.
    pub request_id: String,
    /// The event.
    pub draft: Draft,
    /// The zone, if the draft is a post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// When it was queued, Unix seconds.
    pub queued_at: u64,
}

impl Waiting {
    /// The id this event has if it is dated `created_at`.
    pub fn event_id(&self, created_at: u64) -> String {
        hex::encode(compute_event_id(&UnsignedEvent {
            pubkey: self.agent.clone(),
            created_at,
            kind: self.draft.kind,
            tags: self.draft.tags.clone(),
            content: self.draft.content.clone(),
        }))
    }
}

/// What the owner approved: one event, whole.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    /// The waiting request's id.
    pub(crate) request: String,
    /// The id of the event shown, and to be signed.
    pub(crate) event_id: String,
    /// That event's date.
    pub(crate) created_at: u64,
    /// When the owner approved it.
    pub(crate) approved_at: u64,
    /// All of the above as the content of an event signed with the transport
    /// key, which only the passphrase unlocks. Never sent anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) proof: Option<NostrEvent>,
}

/// Data that belongs to one program (NIP-78). The transport key signs no other
/// event of this kind, so nothing a relay or client can have it sign will do.
const KIND_PROOF: u64 = 30_078;
const PROOF_NAME: &str = "agent-signer approval";

impl Approval {
    fn prove(&mut self, key: &TransportKey) -> Result<(), Error> {
        self.proof = Some(key.sign(UnsignedEvent {
            pubkey: key.pubkey().to_owned(),
            created_at: self.approved_at,
            kind: KIND_PROOF,
            tags: vec![vec!["d".into(), PROOF_NAME.into()]],
            content: to_json(&*self)?,
        })?);
        Ok(())
    }

    /// Whether somebody who could unlock `transport` made this approval.
    pub(crate) fn is_proved(&self, transport: &str) -> bool {
        let mut plain = self.clone();
        plain.proof.take().is_some_and(|proof| {
            proof.pubkey == transport
                && proof.kind == KIND_PROOF
                && verify_event_strict(&proof).is_ok()
                && to_json(&plain).is_ok_and(|text| proof.content == text)
        })
    }
}

/// Present while a signer runs that wants the passphrase at each approval. It
/// only tells `approve` to ask: the signer goes by its policy.
const ASK_FILE: &str = "approve-with-passphrase";

/// Whether the running signer wants the passphrase.
pub fn wants_passphrase(state_dir: &Path) -> bool {
    state_dir.join(ASK_FILE).exists()
}

pub(crate) fn want_passphrase(state_dir: &Path, wanted: bool) -> Result<(), Error> {
    let path = state_dir.join(ASK_FILE);
    if wanted {
        return files::replace_private(&path, "");
    }
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Error::io("remove", &path, e)),
        _ => Ok(()),
    }
}

/// The owner's answer to a waiting request.
#[derive(Debug)]
pub(crate) enum Answer {
    Approved(Approval),
    /// There is an approval file, but `approve` did not write it.
    Unusable,
    Denied,
}

#[derive(Debug, Serialize, Deserialize)]
struct Denial {
    event_id: String,
    denied_at: u64,
}

/// An event that was signed, kept so the same draft is not signed twice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Signed {
    pub(crate) client: String,
    pub(crate) signed_at: u64,
    pub(crate) event: NostrEvent,
}

/// What makes two drafts the same post: kind, tags and content, not the time.
pub(crate) fn draft_digest(draft: &Draft) -> Result<String, Error> {
    let text = serde_json::to_vec(&(draft.kind, &draft.tags, &draft.content))
        .map_err(|e| Error::Invalid(format!("draft: {e}")))?;
    Ok(hex::encode(Sha256::digest(text)))
}

fn waiting_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("pending")
}

fn signed_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("signed")
}

fn denied_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("denied")
}

fn waiting_file(state_dir: &Path, id: &str, extension: &str) -> PathBuf {
    waiting_dir(state_dir).join(format!("{id}.{extension}"))
}

fn to_json<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string_pretty(value).map_err(|e| Error::Invalid(format!("state file: {e}")))
}

pub(crate) fn prepare(state_dir: &Path) -> Result<(), Error> {
    files::create_private_dir(&waiting_dir(state_dir))?;
    files::create_private_dir(&denied_dir(state_dir))?;
    files::create_private_dir(&signed_dir(state_dir))
}

/// Remove files that a kill left unfinished in the state directory. Called at
/// start, before anything is written.
pub(crate) fn remove_unfinished(state_dir: &Path) -> Result<(), Error> {
    use crate::{clients, keys};
    let own = [
        clients::CLIENTS_FILE,
        ASK_FILE,
        keys::AGENT_KEY_FILE,
        keys::TRANSPORT_KEY_FILE,
        keys::TRANSPORT_PUBKEY_FILE,
    ];
    files::remove_unfinished(state_dir, |name| own.contains(&name))?;
    for (dir, extensions) in [
        (waiting_dir(state_dir), &["json", "approve", "deny"][..]),
        (denied_dir(state_dir), &["json"]),
        (signed_dir(state_dir), &["json"]),
    ] {
        files::remove_unfinished(&dir, |name| {
            name.split_once('.')
                .is_some_and(|(id, extension)| is_hex32(id) && extensions.contains(&extension))
        })?;
    }
    Ok(())
}

/// Every waiting request, oldest first.
///
/// # Errors
///
/// If the directory or one of its files cannot be read.
pub fn list(state_dir: &Path) -> Result<Vec<Waiting>, Error> {
    let dir = waiting_dir(state_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out: Vec<Waiting> = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| Error::io("read", &dir, e))? {
        let path = entry.map_err(|e| Error::io("read", &dir, e))?.path();
        if path.extension().is_some_and(|e| e == "json") {
            let text = match files::read_private(&path) {
                Ok(text) => text,
                // Answered or revoked since the directory was read.
                Err(_) if !path.exists() => continue,
                Err(e) => return Err(e),
            };
            out.push(
                serde_json::from_str(&text)
                    .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?,
            );
        }
    }
    out.sort_by(|a, b| (a.queued_at, &a.id).cmp(&(b.queued_at, &b.id)));
    Ok(out)
}

pub(crate) fn save(state_dir: &Path, item: &Waiting) -> Result<(), Error> {
    files::replace_private(&waiting_file(state_dir, &item.id, "json"), &to_json(item)?)
}

pub(crate) fn remove(state_dir: &Path, id: &str) {
    for extension in ["json", "approve", "deny"] {
        let _ = std::fs::remove_file(waiting_file(state_dir, id, extension));
    }
}

/// Drop everything a client has waiting.
pub(crate) fn forget_client(state_dir: &Path, client: &str) -> Result<(), Error> {
    for item in list(state_dir)?.iter().filter(|w| w.client == client) {
        let path = waiting_file(state_dir, &item.id, "json");
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::io("remove", &path, e))
            }
            _ => remove(state_dir, &item.id),
        }
    }
    Ok(())
}

/// The owner's answer to `id`, if there is one. A denial wins over an approval.
pub(crate) fn answer(state_dir: &Path, id: &str) -> Option<Answer> {
    if waiting_file(state_dir, id, "deny").exists() {
        return Some(Answer::Denied);
    }
    let path = waiting_file(state_dir, id, "approve");
    if std::fs::symlink_metadata(&path).is_err() {
        return None;
    }
    let approval = files::read_private(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    Some(approval.map_or(Answer::Unusable, Answer::Approved))
}

/// Remove an approval and leave the request waiting. Returns whether there
/// was one.
pub(crate) fn withdraw(state_dir: &Path, id: &str) -> Result<bool, Error> {
    let path = waiting_file(state_dir, id, "approve");
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io("remove", &path, e)),
    }
}

/// Approve `item`, as it was shown, dated `created_at`. The running signer
/// acts on it within seconds. `key`, from [`TransportKey::unlock`], shows that
/// the passphrase was given. Returns the id of the event to be signed.
///
/// # Errors
///
/// If the request no longer waits, or was answered already.
pub fn approve(
    state_dir: &Path,
    item: &Waiting,
    created_at: u64,
    now: u64,
    key: Option<&TransportKey>,
) -> Result<String, Error> {
    require_waiting(state_dir, &item.id)?;
    let mut approval = Approval {
        request: item.id.clone(),
        event_id: item.event_id(created_at),
        created_at,
        approved_at: now,
        proof: None,
    };
    if let Some(key) = key {
        approval.prove(key)?;
    }
    let path = waiting_file(state_dir, &item.id, "approve");
    files::create_private(&path, &to_json(&approval)?)?;
    Ok(approval.event_id)
}

/// Turn down the request under `id`. It holds even if no signer is running.
///
/// # Errors
///
/// If nothing waits under `id`, or it was turned down already.
pub fn deny(state_dir: &Path, id: &str) -> Result<(), Error> {
    require_waiting(state_dir, id)?;
    files::create_private(&waiting_file(state_dir, id, "deny"), "")
}

fn require_waiting(state_dir: &Path, id: &str) -> Result<(), Error> {
    if is_hex32(id) && waiting_file(state_dir, id, "json").exists() {
        Ok(())
    } else {
        Err(Error::Invalid(format!("nothing is waiting under {id}")))
    }
}

/// Remember that the owner turned this down.
pub(crate) fn keep_denied(state_dir: &Path, item: &Waiting, now: u64) -> Result<(), Error> {
    let denial = Denial {
        event_id: item.id.clone(),
        denied_at: now,
    };
    let name = format!("{}.json", draft_digest(&item.draft)?);
    files::replace_private(&denied_dir(state_dir).join(name), &to_json(&denial)?)
}

/// Whether the owner turned down this post, under any date, within `window`.
pub(crate) fn was_denied(
    state_dir: &Path,
    digest: &str,
    window: u64,
    now: u64,
) -> Result<bool, Error> {
    let path = denied_dir(state_dir).join(format!("{digest}.json"));
    if !path.exists() {
        return Ok(false);
    }
    let denial: Denial = serde_json::from_str(&files::read_private(&path)?)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    Ok(now.saturating_sub(denial.denied_at) < window)
}

pub(crate) fn find_signed(
    state_dir: &Path,
    digest: &str,
    window: u64,
    now: u64,
) -> Result<Option<Signed>, Error> {
    let path = signed_dir(state_dir).join(format!("{digest}.json"));
    if !path.exists() {
        return Ok(None);
    }
    let signed: Signed = serde_json::from_str(&files::read_private(&path)?)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    Ok((now.saturating_sub(signed.signed_at) < window).then_some(signed))
}

/// The id of the event signed for `item` since it was queued. A request still
/// waits then only because the signer was killed; it sends that event when it
/// runs again.
///
/// # Errors
///
/// If the record cannot be read.
pub fn signed_for(state_dir: &Path, item: &Waiting) -> Result<Option<String>, Error> {
    let digest = draft_digest(&item.draft)?;
    let signed = find_signed(state_dir, &digest, u64::MAX, 0)?;
    Ok(signed
        .filter(|s| s.client == item.client && s.signed_at >= item.queued_at)
        .map(|s| s.event.id))
}

pub(crate) fn keep_signed(state_dir: &Path, digest: &str, signed: &Signed) -> Result<(), Error> {
    let text =
        serde_json::to_string(signed).map_err(|e| Error::Invalid(format!("signed event: {e}")))?;
    files::replace_private(&signed_dir(state_dir).join(format!("{digest}.json")), &text)
}

/// Drop signed events and denials older than `window`. Best effort.
pub(crate) fn prune(state_dir: &Path, window: u64, now: u64) {
    #[derive(Deserialize)]
    struct Kept {
        #[serde(alias = "signed_at", alias = "denied_at")]
        at: u64,
    }
    for dir in [signed_dir(state_dir), denied_dir(state_dir)] {
        let Ok(dir) = std::fs::read_dir(dir) else {
            continue;
        };
        for path in dir.flatten().map(|e| e.path()) {
            let old = files::read_private(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<Kept>(&t).ok())
                .is_some_and(|k| now.saturating_sub(k.at) >= window);
            if old {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}
