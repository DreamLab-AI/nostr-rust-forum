//! The append-only audit log: one JSON object on each line.
//!
//! An entry says what was asked, by whom, the verdict and the event id. It
//! never holds content, a connection secret or key material. The signer syncs
//! the entry to disk before it releases a signature, and releases nothing if
//! that write fails.
//!
//! The file is opened for appending only and this crate never rewrites it. That
//! does not stop the user who owns it; see the crate documentation.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};

use crate::Error;

/// The log's name inside the state directory.
pub const AUDIT_FILE: &str = "audit.jsonl";

/// Never follow a link or block on a pipe where the log should be.
const PLAIN_FILE_ONLY: i32 = OFlags::NOFOLLOW.union(OFlags::NONBLOCK).bits() as i32;

fn require_regular(file: &File, path: &Path) -> Result<(), Error> {
    let meta = file.metadata().map_err(|e| Error::io("open", path, e))?;
    if meta.is_file() {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{} is not a regular file",
            path.display()
        )))
    }
}

/// What the signer did with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The signer started.
    Started,
    /// The signer stopped.
    Stopped,
    /// A request that signs nothing was answered.
    Answered,
    /// The request waits for the owner.
    Queued,
    /// The event was signed.
    Signed,
    /// The same signed event was returned again; nothing new was signed.
    Repeated,
    /// The request was refused.
    Refused,
    /// The owner turned the request down.
    Denied,
    /// The request waited too long for the owner.
    Expired,
    /// Requests dropped unread; `reason` says why.
    Dropped,
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Unix seconds.
    pub at: u64,
    /// The outcome.
    pub verdict: Verdict,
    /// The client's public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// The client's name in the policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// The NIP-46 method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The NIP-46 request id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Event kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<u64>,
    /// Zone name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The event id, computed by the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// For an approved request, the id it was queued under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_as: Option<String>,
    /// Why, as a stable code and a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Entry {
    /// An entry with only a time and a verdict.
    pub fn new(at: u64, verdict: Verdict) -> Self {
        Self {
            at,
            verdict,
            client: None,
            client_name: None,
            method: None,
            request_id: None,
            kind: None,
            zone: None,
            event_id: None,
            approved_as: None,
            reason: None,
        }
    }
}

/// The open log.
#[derive(Debug)]
pub struct AuditLog {
    file: File,
    path: PathBuf,
}

impl AuditLog {
    /// Open or create the log in `state_dir`.
    ///
    /// # Errors
    ///
    /// If it cannot be opened or repaired after a torn last line.
    pub fn open(state_dir: &Path) -> Result<Self, Error> {
        let path = state_dir.join(AUDIT_FILE);
        let fail = |e| Error::io("open", &path, e);
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(PLAIN_FILE_ONLY)
            .open(&path)
            .map_err(fail)?;
        require_regular(&file, &path)?;
        // A crash can leave half a line. End it, so the next entry stands alone.
        if file.metadata().map_err(fail)?.len() > 0 {
            let mut last = [0u8];
            file.seek(SeekFrom::End(-1)).map_err(fail)?;
            file.read_exact(&mut last).map_err(fail)?;
            if last != *b"\n" {
                file.write_all(b"\n").map_err(fail)?;
            }
        }
        Ok(Self { file, path })
    }

    /// Append one entry and sync it to disk.
    ///
    /// # Errors
    ///
    /// If the write or the sync fails.
    pub fn append(&mut self, entry: &Entry) -> Result<(), Error> {
        let mut line = serde_json::to_string(entry)
            .map_err(|e| Error::Invalid(format!("audit entry: {e}")))?;
        line.push('\n');
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|e| Error::io("write", &self.path, e))
    }
}

#[cfg(test)]
impl AuditLog {
    /// Swap the open file for one that refuses every write.
    pub(crate) fn make_unwritable(&mut self) {
        self.file = File::open(&self.path).expect("reopen read-only");
    }
}

/// Read the log: its entries, and how many lines could not be read.
///
/// # Errors
///
/// If the file cannot be read. A missing file is an empty log.
pub fn read(state_dir: &Path) -> Result<(Vec<Entry>, usize), Error> {
    let path = state_dir.join(AUDIT_FILE);
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(PLAIN_FILE_ONLY)
        .open(&path);
    let mut file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(Error::io("read", &path, e)),
    };
    require_regular(&file, &path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| Error::io("read", &path, e))?;
    let mut entries = Vec::new();
    let mut unreadable = 0;
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        match serde_json::from_slice(line) {
            Ok(entry) => entries.push(entry),
            Err(_) => unreadable += 1,
        }
    }
    Ok((entries, unreadable))
}
