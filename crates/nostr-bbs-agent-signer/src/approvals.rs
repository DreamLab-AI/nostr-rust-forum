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

use crate::files::{self, Lock};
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

/// Held while a waiting request is settled, given its stored event or turned
/// down, so that these exclude each other: an event is withdrawn or it leaves.
const ANSWER_LOCK: &str = "answers.lock";
const LOCK_TRIES: u32 = 40;
const LOCK_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

/// The lock, for the signer. It waits two seconds at most: a command of the
/// owner's that hangs must not stop it.
pub(crate) fn lock_answers(state_dir: &Path) -> Result<Lock, Error> {
    let path = state_dir.join(ANSWER_LOCK);
    for _ in 0..LOCK_TRIES {
        if let Some(lock) = Lock::attempt(&path)? {
            return Ok(lock);
        }
        std::thread::sleep(LOCK_PAUSE);
    }
    Err(Error::Io(format!("{} is held", path.display())))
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
    /// With the id of the event that was signed before and is withdrawn, if any.
    Denied(Option<String>),
}

#[derive(Debug, Serialize, Deserialize)]
struct Denial {
    event_id: String,
    denied_at: u64,
    /// The event that was signed before and is withdrawn by this, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withdrawn: Option<String>,
}

/// An event that was signed, kept so the same draft is not signed twice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Signed {
    pub(crate) client: String,
    /// The waiting request it was signed for, if it waited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) request: Option<String>,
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

/// Take a request away before its signed event leaves. After this nobody can
/// withdraw the event, so it must have happened: the file is gone, and the
/// directory synced.
pub(crate) fn clear(state_dir: &Path, id: &str) -> Result<(), Error> {
    let path = waiting_file(state_dir, id, "json");
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(Error::io("remove", &path, e))
        }
        _ => {}
    }
    remove(state_dir, id);
    files::sync_parent(&path)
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
    let path = waiting_file(state_dir, id, "deny");
    if path.exists() {
        let withdrawn = files::read_private(&path).ok();
        return Some(Answer::Denied(
            withdrawn.filter(|id| is_hex32(id)).map(|id| id.to_string()),
        ));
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
/// If the request's event was signed already, by a signer that was killed
/// before it answered, the event is withdrawn: its stored copy, the only one,
/// is destroyed before this returns, and its id is given back. The denial is
/// written first and wins over a stored event, so a kill in between lets
/// nothing out. It names the withdrawn event, so whoever finishes the denial
/// after a kill, the next start or a second `deny`, can still say so.
///
/// # Errors
///
/// If nothing waits under `id`, or it was turned down already.
pub fn deny(state_dir: &Path, id: &str, now: u64) -> Result<Option<String>, Error> {
    let _lock = Lock::wait(&state_dir.join(ANSWER_LOCK))?;
    require_waiting(state_dir, id)?;
    let answer = waiting_file(state_dir, id, "deny");
    if answer.exists() {
        return Err(Error::Invalid(format!("{id} was turned down already")));
    }
    let path = waiting_file(state_dir, id, "json");
    let item: Waiting = serde_json::from_str(&files::read_private(&path)?)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    let signed = signed_for(state_dir, &item)?;
    let withdrawn = match &signed {
        Some(id) => Some(id.clone()),
        None => withdrawn_by_denial(state_dir, &item)?,
    };
    keep_denied(state_dir, &item, withdrawn.clone(), now)?;
    if signed.is_some() {
        destroy(&signed_file(state_dir, &draft_digest(&item.draft)?))?;
    }
    files::create_private(&answer, withdrawn.as_deref().unwrap_or_default())?;
    Ok(withdrawn)
}

fn destroy(path: &Path) -> Result<(), Error> {
    std::fs::remove_file(path).map_err(|e| Error::io("remove", path, e))?;
    files::sync_parent(path)
}

/// The event that a denial of `item` withdrew, if the denial was recorded. The
/// owner's command may have been killed before it wrote its answer.
pub(crate) fn withdrawn_by_denial(
    state_dir: &Path,
    item: &Waiting,
) -> Result<Option<String>, Error> {
    let denial = find_denial(state_dir, &draft_digest(&item.draft)?)?;
    Ok(denial
        .filter(|d| d.event_id == item.id)
        .and_then(|d| d.withdrawn))
}

/// Finish, at start, what a killed `deny` left: destroy a stored event whose
/// denial is recorded, and write the answer for a request whose event was
/// withdrawn. The signer then answers and logs it like any other denial.
pub(crate) fn finish_denials(state_dir: &Path, window: u64, now: u64) -> Result<(), Error> {
    let _lock = lock_answers(state_dir)?;
    for path in signed_files(state_dir)? {
        let digest = path.file_stem().and_then(|n| n.to_str());
        if was_denied(state_dir, digest.unwrap_or_default(), window, now)? {
            destroy(&path)?;
        }
    }
    for item in list(state_dir)? {
        let answer = waiting_file(state_dir, &item.id, "deny");
        if answer.exists() {
            continue;
        }
        if let Some(id) = withdrawn_by_denial(state_dir, &item)? {
            files::create_private(&answer, &id)?;
        }
    }
    Ok(())
}

/// The id of a signed event that was handed to its client, found by the start
/// of its own id or of the request's. It can no longer be withdrawn.
///
/// # Errors
///
/// If the stored events cannot be read.
pub fn handed_over(state_dir: &Path, prefix: &str) -> Result<Option<String>, Error> {
    let found = signed_files(state_dir)?
        .iter()
        // One that is damaged says nothing. The signer reports it.
        .filter_map(|path| read_signed(path).ok())
        .find(|s| {
            let request = s.request.as_deref().unwrap_or_default();
            s.event.id.starts_with(prefix) || request.starts_with(prefix)
        });
    Ok(found.map(|s| s.event.id))
}

fn require_waiting(state_dir: &Path, id: &str) -> Result<(), Error> {
    if is_hex32(id) && waiting_file(state_dir, id, "json").exists() {
        Ok(())
    } else {
        Err(Error::Invalid(format!("nothing is waiting under {id}")))
    }
}

/// Remember that the owner turned this down.
pub(crate) fn keep_denied(
    state_dir: &Path,
    item: &Waiting,
    withdrawn: Option<String>,
    now: u64,
) -> Result<(), Error> {
    let denial = Denial {
        event_id: item.id.clone(),
        denied_at: now,
        withdrawn,
    };
    let name = format!("{}.json", draft_digest(&item.draft)?);
    files::replace_private(&denied_dir(state_dir).join(name), &to_json(&denial)?)
}

fn find_denial(state_dir: &Path, digest: &str) -> Result<Option<Denial>, Error> {
    let path = denied_dir(state_dir).join(format!("{digest}.json"));
    if !path.exists() {
        return Ok(None);
    }
    serde_json::from_str(&files::read_private(&path)?)
        .map(Some)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
}

/// Whether the owner turned down this post, under any date, within `window`.
pub(crate) fn was_denied(
    state_dir: &Path,
    digest: &str,
    window: u64,
    now: u64,
) -> Result<bool, Error> {
    let denial = find_denial(state_dir, digest)?;
    Ok(denial.is_some_and(|d| now.saturating_sub(d.denied_at) < window))
}

fn signed_file(state_dir: &Path, digest: &str) -> PathBuf {
    signed_dir(state_dir).join(format!("{digest}.json"))
}

fn signed_files(state_dir: &Path) -> Result<Vec<PathBuf>, Error> {
    let dir = signed_dir(state_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| Error::io("read", &dir, e))? {
        let path = entry.map_err(|e| Error::io("read", &dir, e))?.path();
        if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
    Ok(out)
}

/// Why `text` is no stored event: the first field that does not fit, and what
/// belongs there. The JSON library's own message would repeat what stands there.
fn misfit(text: &str) -> String {
    use serde_json::Value;
    let Ok(whole) = serde_json::from_str::<Value>(text) else {
        return "not a stored event: it is not JSON".into();
    };
    type Fits = fn(&Value) -> bool;
    let is_tags: Fits = |v| {
        let is_tag = |t: &Value| t.as_array().is_some_and(|t| t.iter().all(Value::is_string));
        v.as_array().is_some_and(|tags| tags.iter().all(is_tag))
    };
    let is_optional_text: Fits = |v| v.is_null() || v.is_string();
    let fields: [(&str, &str, Fits); 11] = [
        ("client", "text", Value::is_string),
        ("request", "text", is_optional_text),
        ("signed_at", "a whole number", Value::is_u64),
        ("event", "an object", Value::is_object),
        ("event.id", "text", Value::is_string),
        ("event.pubkey", "text", Value::is_string),
        ("event.created_at", "a whole number", Value::is_u64),
        ("event.kind", "a whole number", Value::is_u64),
        ("event.tags", "lists of text", is_tags),
        ("event.content", "text", Value::is_string),
        ("event.sig", "text", Value::is_string),
    ];
    for (name, wanted, fits) in fields {
        let found = whole.pointer(&format!("/{}", name.replace('.', "/")));
        // `request` may be missing.
        if !fits(found.unwrap_or(&Value::Null)) {
            return format!("not a stored event: {name} is not {wanted}");
        }
    }
    "not a stored event".into()
}

/// Read a stored event and check it: whole, with a good id and signature, and
/// for the draft its file is named after.
fn read_signed(path: &Path) -> Result<Signed, Error> {
    let bad = |why: String| {
        Error::Invalid(format!(
            "{}: {why}. Look for this post on the forum, then remove the file; if the same text \
             is asked for after that, it is a new post",
            path.display()
        ))
    };
    let text = files::read_private(path)?;
    let signed: Signed = serde_json::from_str(&text).map_err(|_| bad(misfit(&text)))?;
    let event = &signed.event;
    verify_event_strict(event).map_err(|_| bad("its id or signature is wrong".into()))?;
    let digest = draft_digest(&Draft {
        kind: event.kind,
        created_at: event.created_at,
        tags: event.tags.clone(),
        content: event.content.clone(),
    })?;
    if path.file_stem().and_then(|n| n.to_str()) != Some(digest.as_str()) {
        return Err(bad("it holds another post than its name says".into()));
    }
    Ok(signed)
}

fn check_author(path: &Path, signed: &Signed, agent: &str) -> Result<(), Error> {
    if signed.event.pubkey == agent {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "{}: signed by another key than the agent's; remove the file",
        path.display()
    )))
}

/// Check every stored event, at start.
pub(crate) fn check_signed(state_dir: &Path, agent: &str) -> Result<(), Error> {
    for path in signed_files(state_dir)? {
        check_author(&path, &read_signed(&path)?, agent)?;
    }
    Ok(())
}

pub(crate) fn find_signed(
    state_dir: &Path,
    agent: &str,
    digest: &str,
    window: u64,
    now: u64,
) -> Result<Option<Signed>, Error> {
    let path = signed_file(state_dir, digest);
    if !path.exists() {
        return Ok(None);
    }
    let signed = read_signed(&path)?;
    check_author(&path, &signed, agent)?;
    Ok((now.saturating_sub(signed.signed_at) < window).then_some(signed))
}

/// The id of the event signed for `item` since it was queued. A request still
/// waits then only because the signer was killed before it answered. Nobody has
/// the event yet: a request is cleared before its event leaves.
///
/// # Errors
///
/// If the record cannot be read.
pub fn signed_for(state_dir: &Path, item: &Waiting) -> Result<Option<String>, Error> {
    let digest = draft_digest(&item.draft)?;
    let signed = find_signed(state_dir, &item.agent, &digest, u64::MAX, 0)?;
    Ok(signed
        .filter(|s| s.client == item.client && s.signed_at >= item.queued_at)
        .map(|s| s.event.id))
}

pub(crate) fn keep_signed(state_dir: &Path, digest: &str, signed: &Signed) -> Result<(), Error> {
    let text =
        serde_json::to_string(signed).map_err(|e| Error::Invalid(format!("signed event: {e}")))?;
    files::replace_private(&signed_file(state_dir, digest), &text)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `deny` comes while the signer is answering, so it has to wait, and then
    /// finds that the answer has gone. Nothing here goes by the clock: `deny`
    /// says when it has come to the lock, or ends without having come to one.
    #[test]
    fn a_denial_waits_for_an_answer_that_is_leaving() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let state = dir.path().join("state");
        files::create_private_dir(&state).expect("directory");
        prepare(&state).expect("prepare");
        let mut item = Waiting {
            id: String::new(),
            agent: "a".repeat(64),
            client: "c".repeat(64),
            request_id: "1".into(),
            draft: Draft {
                kind: 42,
                created_at: 1_000,
                tags: Vec::new(),
                content: "x".into(),
            },
            zone: None,
            queued_at: 1_000,
        };
        item.id = item.event_id(1_000);
        save(&state, &item).expect("save");

        let answering = lock_answers(&state).expect("lock");
        let (told, came) = std::sync::mpsc::channel();
        let denied = std::thread::scope(|threads| {
            let deny = threads.spawn(|| {
                files::ABOUT_TO_WAIT.set(Some(told));
                let denied = deny(&state, &item.id, 1_001);
                files::ABOUT_TO_WAIT.set(None);
                denied
            });
            let waits = came.recv().is_ok();
            clear(&state, &item.id).expect("clear");
            drop(answering);
            let denied = deny.join().expect("deny");
            assert!(waits, "deny did not wait: {denied:?}");
            denied
        });
        let why = denied.expect_err("too late").to_string();
        assert!(why.contains("nothing is waiting"), "{why}");
        assert!(!waiting_file(&state, &item.id, "deny").exists());
    }
}
