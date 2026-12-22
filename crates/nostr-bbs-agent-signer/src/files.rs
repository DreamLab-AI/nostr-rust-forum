//! Private files: an owner-only directory, whole-file replacement and a lock.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{flock, FlockOperation, OFlags};

use crate::Error;

/// Largest private file this crate reads.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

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
    let refuse = |why: &str| Err(Error::Invalid(format!("{}: {why}", dir.display())));
    if !meta.is_dir() {
        return refuse("not a directory (a symbolic link is refused)");
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return refuse("belongs to another user");
    }
    if meta.mode() & 0o077 != 0 {
        return refuse("other users can enter it; run chmod 700 on it");
    }
    Ok(())
}

/// Read a file only this user can read. Symbolic links are not followed.
///
/// # Errors
///
/// If it is missing, a link, another user's, readable by others, or too large.
pub fn read_private(path: &Path) -> Result<zeroize::Zeroizing<String>, Error> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|e| Error::io("open", path, e))?;
    let meta = file.metadata().map_err(|e| Error::io("open", path, e))?;
    let refuse = |why: &str| Err(Error::Invalid(format!("{}: {why}", path.display())));
    if !meta.is_file() {
        return refuse("not a regular file");
    }
    let mine = meta.uid() == rustix::process::geteuid().as_raw();
    // systemd hands a credential over as root's own file with an access list for
    // this user, and the list's mask then shows as the group-read bit.
    let roots = meta.uid() == 0 && meta.gid() == 0;
    if !mine && !roots {
        return refuse("belongs to another user");
    }
    let others = if mine { 0o077 } else { 0o037 };
    if meta.mode() & others != 0 {
        return refuse("other users can read it; run chmod 600 on it");
    }
    if meta.len() > MAX_FILE_BYTES {
        return refuse("too large");
    }
    // Sized up front so the buffer never moves and leaves a copy behind.
    let mut text = zeroize::Zeroizing::new(String::with_capacity(meta.len() as usize + 1));
    file.read_to_string(&mut text)
        .map_err(|e| Error::io("read", path, e))?;
    Ok(text)
}

/// Create a 0600 file that must not exist yet, and sync it.
///
/// # Errors
///
/// If it exists already or cannot be written.
pub fn create_private(path: &Path, contents: &str) -> Result<(), Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::io("create", path, e))?;
    file.write_all(contents.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::io("write", path, e))?;
    sync_parent(path)
}

/// Replace a file whole: temporary file, sync, rename, directory sync.
///
/// # Errors
///
/// If any step fails; the old file is then still in place.
pub fn replace_private(path: &Path, contents: &str) -> Result<(), Error> {
    let tmp = temporary(path);
    let _ = std::fs::remove_file(&tmp);
    create_private(&tmp, contents)?;
    std::fs::rename(&tmp, path).map_err(|e| Error::io("replace", path, e))?;
    sync_parent(path)
}

fn temporary(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".tmp-{}", std::process::id()));
    PathBuf::from(name)
}

fn sync_parent(path: &Path) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| Error::io("sync", parent, e))
}

/// An exclusive lock, held until dropped.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code)] File);

impl Lock {
    fn open(path: &Path) -> Result<File, Error> {
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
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
