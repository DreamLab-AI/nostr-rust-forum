//! Requests waiting for the owner, and the events already signed.
//!
//! Both are small JSON files in the state directory. The signer writes a
//! waiting request; the owner's `approve` or `deny` command, run as the same
//! user, writes a marker beside it; the signer acts on the marker. What is
//! signed is the text the signer stored and the owner read, never a second
//! copy from the client.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use nostr_bbs_core::NostrEvent;

use crate::files;
use crate::policy::{is_hex32, Draft};
use crate::Error;

/// A request waiting for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiting {
    /// The event id as asked for. The owner approves by this id.
    pub id: String,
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

/// The owner's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Sign it.
    Approve,
    /// Do not sign it.
    Deny,
}

impl Decision {
    fn extension(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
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

pub(crate) fn prepare(state_dir: &Path) -> Result<(), Error> {
    files::create_private_dir(&waiting_dir(state_dir))?;
    files::create_private_dir(&signed_dir(state_dir))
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
            out.push(
                serde_json::from_str(&files::read_private(&path)?)
                    .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?,
            );
        }
    }
    out.sort_by(|a, b| (a.queued_at, &a.id).cmp(&(b.queued_at, &b.id)));
    Ok(out)
}

pub(crate) fn save(state_dir: &Path, item: &Waiting) -> Result<(), Error> {
    let text = serde_json::to_string_pretty(item)
        .map_err(|e| Error::Invalid(format!("waiting request: {e}")))?;
    files::replace_private(
        &waiting_dir(state_dir).join(format!("{}.json", item.id)),
        &text,
    )
}

pub(crate) fn remove(state_dir: &Path, id: &str) {
    for ext in ["json", "approve", "deny"] {
        let _ = std::fs::remove_file(waiting_dir(state_dir).join(format!("{id}.{ext}")));
    }
}

/// The owner's answer to `id`, if there is one. A denial wins over an approval.
pub(crate) fn decision(state_dir: &Path, id: &str) -> Option<Decision> {
    [Decision::Deny, Decision::Approve].into_iter().find(|d| {
        waiting_dir(state_dir)
            .join(format!("{id}.{}", d.extension()))
            .exists()
    })
}

/// Record the owner's answer. The running signer acts on it within seconds.
///
/// # Errors
///
/// If nothing waits under `id`, or it was answered already.
pub fn decide(state_dir: &Path, id: &str, decision: Decision) -> Result<(), Error> {
    let dir = waiting_dir(state_dir);
    if !is_hex32(id) || !dir.join(format!("{id}.json")).exists() {
        return Err(Error::Invalid(format!("nothing is waiting under {id}")));
    }
    files::create_private(&dir.join(format!("{id}.{}", decision.extension())), "")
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

pub(crate) fn keep_signed(state_dir: &Path, digest: &str, signed: &Signed) -> Result<(), Error> {
    let text =
        serde_json::to_string(signed).map_err(|e| Error::Invalid(format!("signed event: {e}")))?;
    files::replace_private(&signed_dir(state_dir).join(format!("{digest}.json")), &text)
}

/// Drop signed events older than `window`. Best effort.
pub(crate) fn prune_signed(state_dir: &Path, window: u64, now: u64) {
    let Ok(dir) = std::fs::read_dir(signed_dir(state_dir)) else {
        return;
    };
    for path in dir.flatten().map(|e| e.path()) {
        let old = files::read_private(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Signed>(&t).ok())
            .is_some_and(|s| now.saturating_sub(s.signed_at) >= window);
        if old {
            let _ = std::fs::remove_file(&path);
        }
    }
}
