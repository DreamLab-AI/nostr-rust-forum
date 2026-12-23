//! Files nobody else can have written, and files nobody else can read.
//!
//! The signer trusts its policy, keys, client list, queue and log because only
//! one operating system user can write them. This module checks that, and that
//! nobody else could swap a directory on the way to them. It reads owners and
//! mode bits. It cannot see who may become that user, what root does, or an
//! access list that the group bits do not show.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{flock, FlockOperation, OFlags};

use crate::Error;

/// Largest private file this crate reads whole.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Never follow a link, and never block on a pipe.
pub(crate) const PLAIN: i32 = OFlags::NOFOLLOW.union(OFlags::NONBLOCK).bits() as i32;

const STICKY: u32 = 0o1000;
const OTHERS_WRITE: u32 = 0o022;
const OTHERS_ANY: u32 = 0o077;

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn refuse(path: &Path, why: &str) -> Error {
    Error::Invalid(format!("{}: {why}", path.display()))
}

/// Why a file or directory owned by `uid` with `mode` could have been changed
/// by someone other than `me` or root.
fn changeable(uid: u32, mode: u32, me: u32) -> Option<&'static str> {
    if uid != me && uid != 0 {
        Some("belongs to another user")
    } else if mode & OTHERS_WRITE != 0 {
        Some("other users can change it; remove write permission for group and others")
    } else {
        None
    }
}

/// Why a private file with this owner, group and mode is not private to `me`.
fn exposed(uid: u32, gid: u32, mode: u32, me: u32) -> Option<&'static str> {
    changeable(uid, mode, me).or_else(|| readable(uid, gid, mode, me))
}

/// Why a private file could have been read by someone other than `me` or root.
fn readable(uid: u32, gid: u32, mode: u32, me: u32) -> Option<&'static str> {
    // systemd hands a credential over as root's own file with an access list
    // for this user; the list's mask then shows as the group-read bit.
    let others = if uid != me && uid == 0 && gid == 0 {
        OTHERS_ANY & !0o040
    } else {
        OTHERS_ANY
    };
    (mode & others != 0).then_some("other users can read it; run chmod 600 on it")
}

/// Refuse to act for the operator as root, or as a user whose home others can
/// write: they could then change what that user runs.
///
/// # Errors
///
/// As above.
pub fn check_user() -> Result<(), Error> {
    refuse_root(me())?;
    home_of(me()).map_or(Ok(()), |home| check_home(&home))
}

fn check_home(home: &Path) -> Result<(), Error> {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    match std::fs::metadata(home) {
        Ok(meta) => {
            changeable(meta.uid(), meta.mode(), me()).map_or(Ok(()), |why| Err(refuse(home, why)))
        }
        // Service users often have none.
        Err(e) if e.kind() == NotFound => Ok(()),
        // Not seen, so not known to be safe.
        Err(e) if e.kind() == PermissionDenied => Err(refuse(
            home,
            "this user's home cannot be checked. A service with ProtectHome=yes hides homes \
             under /home: give the signer's user a home elsewhere, such as /var/lib/agent-signer",
        )),
        Err(e) => Err(Error::io("check", home, e)),
    }
}

fn refuse_root(uid: u32) -> Result<(), Error> {
    if uid == 0 {
        return Err(Error::Invalid(
            "do not run the signer as root; give it a user of its own".into(),
        ));
    }
    Ok(())
}

/// From the user database, not `HOME`, which the caller sets.
fn home_of(uid: u32) -> Option<PathBuf> {
    let users = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    users
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|f| f.len() > 5 && f[2].parse() == Ok(uid))
        .map(|f| PathBuf::from(f[5]))
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
}

/// Require that nobody but this user and root can swap any directory above
/// `path`, both as written and with links resolved. A sticky directory such as
/// `/tmp` passes: others cannot rename what they do not own there.
///
/// # Errors
///
/// Names the first directory that fails.
pub fn check_above(path: &Path) -> Result<(), Error> {
    let fail = |e| Error::io("check", path, e);
    let written = std::path::absolute(path).map_err(fail)?;
    let parent = written.parent().unwrap_or(Path::new("/"));
    let resolved = parent.canonicalize().map_err(fail)?;
    for dir in parent.ancestors().chain(resolved.ancestors()) {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| Error::io("check", dir, e))?;
        let mode = if meta.is_symlink() || meta.mode() & STICKY != 0 {
            0
        } else {
            meta.mode()
        };
        if let Some(why) = changeable(meta.uid(), mode, me()) {
            return Err(refuse(dir, why));
        }
    }
    Ok(())
}

/// Check a state directory and all it holds: owned by this user or root,
/// writable by nobody else, and no links.
///
/// # Errors
///
/// Names the first file or directory that fails.
pub fn check_state(state_dir: &Path) -> Result<(), Error> {
    check_private_dir(state_dir)?;
    check_above(state_dir)?;
    let mut dirs = vec![state_dir.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| Error::io("read", &dir, e))? {
            let path = entry.map_err(|e| Error::io("read", &dir, e))?.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                // The running signer removes answered requests.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::io("check", &path, e)),
            };
            if !meta.is_dir() && !meta.is_file() {
                return Err(refuse(&path, "not a plain file (a link is refused)"));
            }
            if let Some(why) = changeable(meta.uid(), meta.mode(), me()) {
                return Err(refuse(&path, why));
            }
            if meta.is_dir() {
                dirs.push(path);
            }
        }
    }
    Ok(())
}

/// Create `dir` with mode 0700 if it is missing, then check it.
///
/// # Errors
///
/// As [`check_private_dir`], or if it cannot be created.
pub fn create_private_dir(dir: &Path) -> Result<(), Error> {
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| Error::io("create", dir, e))?;
    }
    check_private_dir(dir)
}

/// Require a real directory, owned by this user, that nobody else can enter.
///
/// # Errors
///
/// If it is missing, a symbolic link, another user's, or open to others.
pub fn check_private_dir(dir: &Path) -> Result<(), Error> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| Error::io("open", dir, e))?;
    if !meta.is_dir() {
        return Err(refuse(dir, "not a directory (a symbolic link is refused)"));
    }
    if meta.uid() != me() {
        return Err(refuse(dir, "belongs to another user"));
    }
    if meta.mode() & OTHERS_ANY != 0 {
        return Err(refuse(dir, "other users can enter it; run chmod 700 on it"));
    }
    Ok(())
}

fn open_plain(path: &Path) -> Result<(File, Metadata), Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(PLAIN)
        .open(path)
        .map_err(|e| Error::io("open", path, e))?;
    let meta = file.metadata().map_err(|e| Error::io("open", path, e))?;
    if !meta.is_file() {
        return Err(refuse(path, "not a regular file"));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(refuse(path, "too large"));
    }
    Ok((file, meta))
}

fn read_all(mut file: File, meta: &Metadata, path: &Path) -> Result<String, Error> {
    // Sized up front so the buffer never moves and leaves a copy behind.
    let mut text = String::with_capacity(meta.len() as usize + 1);
    file.read_to_string(&mut text)
        .map_err(|e| Error::io("read", path, e))?;
    Ok(text)
}

/// Read a file only this user can read. Symbolic links are not followed.
///
/// # Errors
///
/// If it is missing, a link, another user's, readable by others, or too large.
pub fn read_private(path: &Path) -> Result<zeroize::Zeroizing<String>, Error> {
    let (file, meta) = open_plain(path)?;
    if let Some(why) = exposed(meta.uid(), meta.gid(), meta.mode(), me()) {
        return Err(refuse(path, why));
    }
    read_all(file, &meta, path).map(zeroize::Zeroizing::new)
}

/// Read a file others may read but only this user or root can have written,
/// such as the policy. The directories above it are checked too.
///
/// # Errors
///
/// If it is missing, a link, too large, or others could have changed it.
pub fn read_trusted(path: &Path) -> Result<String, Error> {
    let (file, meta) = open_plain(path)?;
    if let Some(why) = changeable(meta.uid(), meta.mode(), me()) {
        return Err(refuse(path, why));
    }
    check_above(path)?;
    read_all(file, &meta, path)
}

/// Create a 0600 file that must not exist yet, and sync it. Another process
/// sees no file or the whole one, never a part.
///
/// # Errors
///
/// If it exists already or cannot be written.
pub fn create_private(path: &Path, contents: &str) -> Result<(), Error> {
    let tmp = write_temporary(path, contents)?;
    // Unlike a rename, a link never replaces what is there.
    let linked = std::fs::hard_link(&tmp, path).map_err(|e| Error::io("create", path, e));
    let _ = std::fs::remove_file(&tmp);
    linked?;
    sync_parent(path)
}

/// Replace a file whole: temporary file, sync, rename, directory sync.
///
/// # Errors
///
/// If any step fails; the old file is then still in place.
pub fn replace_private(path: &Path, contents: &str) -> Result<(), Error> {
    let tmp = write_temporary(path, contents)?;
    std::fs::rename(&tmp, path).map_err(|e| Error::io("replace", path, e))?;
    sync_parent(path)
}

/// Write and sync a new 0600 file beside `path`.
fn write_temporary(path: &Path, contents: &str) -> Result<PathBuf, Error> {
    let tmp = temporary(path);
    let _ = std::fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| Error::io("create", &tmp, e))?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::io("write", &tmp, e))?;
    Ok(tmp)
}

/// Remove what a process that has ended left in `dir` while it wrote a file
/// that `is_ours` names. Only names [`temporary`] gives count. A file of a
/// process that still runs stays: a command of the owner's may be at work.
pub(crate) fn remove_unfinished(dir: &Path, is_ours: impl Fn(&str) -> bool) -> Result<(), Error> {
    for entry in std::fs::read_dir(dir).map_err(|e| Error::io("read", dir, e))? {
        let entry = entry.map_err(|e| Error::io("read", dir, e))?;
        let name = entry.file_name();
        let Some((file, number)) = name.to_str().and_then(|n| n.rsplit_once(".tmp-")) else {
            continue;
        };
        let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
        let writer = number.parse().ok().and_then(rustix::process::Pid::from_raw);
        let Some(writer) = writer.filter(|_| digits && is_ours(file)) else {
            continue;
        };
        // This process has written nothing yet, so its number was another's.
        let ended = writer == rustix::process::getpid()
            || rustix::process::test_kill_process(writer) == Err(rustix::io::Errno::SRCH);
        if ended {
            let path = entry.path();
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::io("remove", &path, e))
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn temporary(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".tmp-{}", std::process::id()));
    PathBuf::from(name)
}

pub(crate) fn sync_parent(path: &Path) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::io("sync", parent, e))
}

#[cfg(test)]
thread_local! {
    /// Told each time this thread has come to a lock that it waits for.
    pub(crate) static ABOUT_TO_WAIT: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

/// An exclusive lock, held until dropped.
#[derive(Debug)]
pub struct Lock(File);

/// Closing the file is not enough: the lock stays while any copy of it is open,
/// and a child process has one until it runs its program.
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

impl Lock {
    fn open(path: &Path) -> Result<File, Error> {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(PLAIN)
            .open(path)
            .map_err(|e| Error::io("open", path, e))
    }

    /// Wait for the lock.
    ///
    /// # Errors
    ///
    /// If the lock file cannot be opened.
    pub fn wait(path: &Path) -> Result<Self, Error> {
        let file = Self::open(path)?;
        #[cfg(test)]
        ABOUT_TO_WAIT.with_borrow(|told| told.as_ref().map(|t| t.send(())));
        flock(&file, FlockOperation::LockExclusive)
            .map_err(|e| Error::io("lock", path, e.into()))?;
        Ok(Self(file))
    }

    /// Take the lock only if nobody holds it.
    ///
    /// # Errors
    ///
    /// If the lock file cannot be opened.
    pub fn attempt(path: &Path) -> Result<Option<Self>, Error> {
        let file = Self::open(path)?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self(file))),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(Error::io("lock", path, e.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A child process has a copy of every open file until it runs its program.
    #[test]
    fn a_dropped_lock_is_free_though_a_copy_of_the_file_is_open() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("lock");
        let lock = Lock::wait(&path).expect("lock");
        let _copy = lock.0.try_clone().expect("copy");
        assert!(Lock::attempt(&path).expect("open").is_none(), "held");
        drop(lock);
        assert!(Lock::attempt(&path).expect("open").is_some(), "free");
    }

    // One process cannot make files as two users, so the rules are tables.
    #[test]
    fn who_could_have_changed_a_file() {
        const ME: u32 = 1000;
        for (uid, mode, fine) in [
            (ME, 0o600, true),
            (ME, 0o644, true),
            (0, 0o644, true),
            (1001, 0o600, false),
            (1001, 0o644, false),
            (ME, 0o664, false),
            (ME, 0o646, false),
            (0, 0o666, false),
        ] {
            assert_eq!(changeable(uid, mode, ME).is_none(), fine, "{uid} {mode:o}");
        }
    }

    #[test]
    fn a_home_that_cannot_be_seen_is_refused_and_a_missing_one_is_not() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("dir");
        let closed = dir.path().join("closed");
        std::fs::create_dir_all(closed.join("home")).expect("dirs");
        let set = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&closed, mode).expect("mode");
        };
        check_home(&closed.join("home")).expect("this user's own");
        check_home(&closed.join("none")).expect("a service user without one");
        set(0);
        let hidden = check_home(&closed.join("home"));
        set(0o700);
        // Root sees through it, and may not run the signer anyway.
        if me() != 0 {
            let why = hidden.expect_err("hidden").to_string();
            assert!(why.contains("ProtectHome"), "{why}");
        }
    }

    #[test]
    fn who_could_have_read_a_private_file() {
        const ME: u32 = 1000;
        for (uid, gid, mode, fine) in [
            (ME, ME, 0o600, true),
            (ME, ME, 0o640, false),
            (ME, ME, 0o604, false),
            // A systemd credential.
            (0, 0, 0o440, true),
            (0, 0, 0o444, false),
            (0, 50, 0o440, false),
            // Another user's, though nobody else can read it.
            (1001, 1001, 0o600, false),
            (1001, 0, 0o600, false),
        ] {
            assert_eq!(
                exposed(uid, gid, mode, ME).is_none(),
                fine,
                "{uid} {mode:o}"
            );
        }
        assert!(refuse_root(0).is_err() && refuse_root(ME).is_ok());
        // Root's own 0440 file is no exception when root is the reader.
        assert!(readable(0, 0, 0o440, 0).is_some());
    }
}
