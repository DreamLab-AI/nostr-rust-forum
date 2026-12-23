//! The append-only audit log: one JSON object on each line.
//!
//! An entry says what was asked, by whom, the verdict and the event id. It
//! never holds content, a connection secret or key material. The signer syncs
//! the entry to disk before it releases a signature, and releases nothing if
//! that write fails.
//!
//! The signer only ever adds to the file. At 8 MiB it is renamed to
//! `audit.1.jsonl`, older ones move up, and seven are kept. A file that still
//! holds entries from the last day is never dropped: the signer then stops
//! signing, because the rate limits are rebuilt from the log. None of this
//! stops the user who owns the files; see the crate documentation.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::files::{self, PLAIN};
use crate::{show, Error};

/// The log's name inside the state directory.
pub const AUDIT_FILE: &str = "audit.jsonl";

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const OLDER_FILES: usize = 7;
/// Entries the rate limits may still need.
const NEEDED_SECS: u64 = 86_400;
/// Longest line read back; the signer writes far shorter ones.
const MAX_LINE_BYTES: u64 = 64 * 1024;

fn older(state_dir: &Path, n: usize) -> PathBuf {
    state_dir.join(format!("audit.{n}.jsonl"))
}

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
    /// An event signed by an earlier run, which was killed before it answered,
    /// was given to its client; nothing new was signed.
    Recovered,
    /// The request was refused.
    Refused,
    /// The owner turned the request down.
    Denied,
    /// The request waited too long for the owner.
    Expired,
    /// An approval was not honoured; the request still waits.
    Lapsed,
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
    /// For a relay sign-in, the relay asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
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
            relay: None,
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
    state_dir: PathBuf,
    max_bytes: u64,
    sync: fn(&File) -> std::io::Result<()>,
}

impl AuditLog {
    /// Open or create the log in `state_dir`.
    ///
    /// # Errors
    ///
    /// If it cannot be opened, or is not a plain file.
    pub fn open(state_dir: &Path) -> Result<Self, Error> {
        Ok(Self {
            file: Self::open_file(state_dir)?,
            state_dir: state_dir.to_owned(),
            max_bytes: MAX_FILE_BYTES,
            sync: File::sync_data,
        })
    }

    fn open_file(state_dir: &Path) -> Result<File, Error> {
        let path = state_dir.join(AUDIT_FILE);
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(PLAIN)
            .open(&path)
            .map_err(|e| Error::io("open", &path, e))?;
        require_regular(&file, &path)?;
        Ok(file)
    }

    /// Append one entry and sync it to disk.
    ///
    /// # Errors
    ///
    /// If the write or the sync fails, or the log is full of recent entries.
    /// The caller must then release nothing.
    pub fn append(&mut self, entry: &Entry) -> Result<(), Error> {
        let line = serde_json::to_string(entry)
            .map_err(|e| Error::Invalid(format!("audit entry: {e}")))?;
        // Clients choose some of the text, and people read this file with cat.
        let mut line = show::ascii_json(&line);
        line.push('\n');
        let path = self.state_dir.join(AUDIT_FILE);
        let fail = |e| Error::io("write", &path, e);
        let mut len = self.file.metadata().map_err(fail)?.len();
        if len > 0 && len + line.len() as u64 > self.max_bytes {
            self.rotate(entry.at)?;
            len = 0;
        }
        // A crash or a full disk leaves half a line. End it first, every time,
        // so that this entry stands alone.
        let mut last = *b"\n";
        if len > 0 {
            self.file.read_exact_at(&mut last, len - 1).map_err(fail)?;
        }
        if last != *b"\n" {
            self.file.write_all(b"\n").map_err(fail)?;
        }
        self.file.write_all(line.as_bytes()).map_err(fail)?;
        (self.sync)(&self.file).map_err(fail)
    }

    fn rotate(&mut self, now: u64) -> Result<(), Error> {
        let dir = &self.state_dir;
        let oldest = older(dir, OLDER_FILES);
        if oldest.exists() {
            let mut newest_entry = 0;
            each_line(&oldest, &mut |e| newest_entry = newest_entry.max(e.at))?;
            if now.saturating_sub(newest_entry) < NEEDED_SECS {
                return Err(Error::Io(format!(
                    "the audit log is full: {} holds entries from the last day",
                    oldest.display()
                )));
            }
        }
        for n in (0..OLDER_FILES).rev() {
            let from = if n == 0 {
                dir.join(AUDIT_FILE)
            } else {
                older(dir, n)
            };
            if from.exists() {
                std::fs::rename(&from, older(dir, n + 1))
                    .map_err(|e| Error::io("move", &from, e))?;
            }
        }
        self.file = Self::open_file(dir)?;
        files::sync_parent(&dir.join(AUDIT_FILE))
    }
}

#[cfg(test)]
impl AuditLog {
    /// Swap the open file for one that refuses every write.
    pub(crate) fn make_unwritable(&mut self) {
        self.file = File::open(self.state_dir.join(AUDIT_FILE)).expect("reopen read-only");
    }

    /// Take writes, and fail to put them on the disk.
    pub(crate) fn make_unsyncable(&mut self) {
        self.sync = |_| Err(std::io::Error::other("no sync"));
    }
}

/// Read one file. Returns how many lines could not be read.
fn each_line(path: &Path, visit: &mut dyn FnMut(Entry)) -> Result<usize, Error> {
    let opened = OpenOptions::new().read(true).custom_flags(PLAIN).open(path);
    let file = match opened {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(Error::io("read", path, e)),
    };
    require_regular(&file, path)?;
    let mut reader = BufReader::new(file);
    let mut unreadable = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_LINE_BYTES)
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::io("read", path, e))?;
        if read == 0 {
            return Ok(unreadable);
        }
        match serde_json::from_slice(&line) {
            Ok(entry) => visit(entry),
            Err(_) if line == b"\n" => {}
            Err(_) => unreadable += 1,
        }
    }
}

/// Visit every entry still kept, oldest first. Returns how many lines could
/// not be read.
///
/// # Errors
///
/// If a file cannot be read. Missing files are empty.
pub fn each(state_dir: &Path, mut visit: impl FnMut(Entry)) -> Result<usize, Error> {
    let mut unreadable = 0;
    for n in (1..=OLDER_FILES).rev() {
        unreadable += each_line(&older(state_dir, n), &mut visit)?;
    }
    Ok(unreadable + each_line(&state_dir.join(AUDIT_FILE), &mut visit)?)
}

/// Every entry still kept, and how many lines could not be read.
///
/// # Errors
///
/// As [`each`].
pub fn read(state_dir: &Path) -> Result<(Vec<Entry>, usize), Error> {
    let mut entries = Vec::new();
    let unreadable = each(state_dir, |e| entries.push(e))?;
    Ok((entries, unreadable))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn small_log(dir: &Path) -> AuditLog {
        let mut log = AuditLog::open(dir).expect("log");
        log.max_bytes = 100; // three entries of about 32 bytes
        log
    }

    #[test]
    fn it_rotates_and_stays_bounded() {
        let dir = tempfile::tempdir().expect("dir");
        let mut log = small_log(dir.path());
        for n in 0..200 {
            let entry = Entry::new(n * DAY, Verdict::Started);
            log.append(&entry).expect("append");
        }
        let (entries, unreadable) = read(dir.path()).expect("read");
        assert_eq!(unreadable, 0);
        assert_eq!(
            std::fs::read_dir(dir.path()).expect("dir").count(),
            1 + OLDER_FILES
        );
        let times: Vec<u64> = entries.iter().map(|e| e.at / DAY).collect();
        let first = times[0];
        assert!(first > 170, "old entries went: {first}");
        assert_eq!(times, (first..200).collect::<Vec<_>>(), "in order, no gap");
    }

    #[test]
    fn it_stops_rather_than_drop_todays_entries() {
        let dir = tempfile::tempdir().expect("dir");
        let mut log = small_log(dir.path());
        let written = (0..200)
            .take_while(|n| log.append(&Entry::new(*n, Verdict::Started)).is_ok())
            .count();
        assert!(written < 200);
        assert_eq!(
            read(dir.path()).expect("read").0.len(),
            written,
            "none lost"
        );
        let tomorrow = Entry::new(DAY + 200, Verdict::Started);
        log.append(&tomorrow).expect("room again a day later");
    }
}
