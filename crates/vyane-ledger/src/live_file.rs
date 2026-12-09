//! Shared lock for one live run ledger.
//!
//! The run ledger append and the monthly rotation share one lock beside the
//! live file. The lock file is `.<live file name>.vyane-lock` in the same
//! directory as the canonical live file. It is not placed in a caller-supplied
//! locks directory, it is not placed under `history-archive/`, and this module
//! does not call [`crate::directory_lock`].
//!
//! Callers in one process take a [`Mutex`] keyed by that canonical path. A
//! poisoned mutex is recovered with `into_inner`, so one panic cannot leave
//! the ledger stuck. Callers in other processes then take an exclusive `fs4`
//! lock on the sidecar file.
//!
//! Append still takes the advisory exclusive `flock` on the data file after
//! the sidecar lock. That data-file lock stays so a binary that has not
//! upgraded yet still excludes this writer during the single-version window.
//! Monthly rotation closes its own handle on the data file before the
//! `rename` that replaces it; cached append handles stay open across that
//! rename and are reopened on the next append (see [`LiveAppender`]). The
//! sidecar lock stays held until that rename returns.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use fs4::fs_std::FileExt;
use vyane_core::error::{ErrorKind, Result, VyaneError};

/// How long monthly rotation waits for the sidecar lock.
pub(crate) const ROTATION_LOCK_WAIT: Duration = Duration::from_secs(30);

const BUSY_MESSAGE: &str = "live ledger is busy";
const LOCK_SUFFIX: &str = ".vyane-lock";
const POLL: Duration = Duration::from_millis(10);

static PROCESS_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

/// How long [`with_live_lock`] waits for the in-process mutex and the sidecar file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LiveLockWait {
    /// Wait until both locks are held. Used by append.
    Block,
    /// Return [`ErrorKind::Io`] `live ledger is busy` without sleeping.
    ///
    /// Constructed by the in-crate rotation probe. Non-test builds do not call
    /// that probe, so the variant is allowed to look unused there.
    #[allow(dead_code)]
    Try,
    /// Poll until `limit` elapses, then return the same busy error.
    Timeout(Duration),
}

/// Run `body` while this process and other processes are excluded from the live file.
///
/// The in-process mutex is acquired first, then the exclusive sidecar file lock.
/// `body` must close any handle it opened on the data file before it returns.
/// Both locks are released after `body` returns, including on error.
pub(crate) fn with_live_lock<T>(
    live: &Path,
    wait: LiveLockWait,
    body: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let deadline = wait.deadline();
    let key = canonical_live_path(live);
    let process = process_mutex(&key);
    let process_guard = acquire_process(&process, wait, deadline)?;
    let file = open_sidecar(&key)?;
    acquire_file(&file, wait, deadline)?;
    let result = body();
    drop(file);
    drop(process_guard);
    result
}

/// Open handles one [`crate::JsonlLedger`] reuses across appends.
///
/// Closing a handle that wrote data is the expensive step on hosts whose
/// file-system filters scan a file when its writer closes it, so the sidecar
/// and data handles stay open between appends. They are never trusted
/// blindly: every append takes the sidecar lock first and then checks that
/// both handles still name the sidecar and live paths (same device and file
/// id). A replaced or removed path is reopened before the write, exactly as
/// the uncached writer would have opened it.
#[cfg(any(unix, windows))]
#[derive(Debug)]
pub(crate) struct LiveAppender {
    key: PathBuf,
    sidecar: File,
    data: File,
}

/// How many times an append reopens a sidecar that another process replaced
/// between the open and the lock before it gives up.
#[cfg(any(unix, windows))]
const IDENTITY_ATTEMPTS: usize = 3;

/// Append one already-terminated record line under both locks, reusing the
/// handles held in `cache`.
///
/// Lock order and the critical section match [`with_live_lock`] plus the
/// data-file `flock` taken by the uncached writer: the in-process mutex, the
/// exclusive sidecar lock, the exclusive data-file lock, line-boundary
/// repair, one `write_all`, then the data-file and sidecar unlocks. Any error
/// drops the cached handles so the next append starts from fresh opens.
#[cfg(any(unix, windows))]
pub(crate) fn append_line_cached(
    live: &Path,
    cache: &Mutex<Option<LiveAppender>>,
    line: &[u8],
) -> Result<()> {
    let key = canonical_live_path(live);
    let process = process_mutex(&key);
    let _process_guard = recover(process.lock());
    let mut cache = match cache.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if cache.as_ref().is_some_and(|cached| cached.key != key) {
        *cache = None;
    }
    let result = append_under_cache(&key, live, &mut cache, line);
    if result.is_err() {
        *cache = None;
    }
    result
}

#[cfg(any(unix, windows))]
fn append_under_cache(
    key: &Path,
    live: &Path,
    cache: &mut Option<LiveAppender>,
    line: &[u8],
) -> Result<()> {
    let sidecar = sidecar_path(key);
    for _attempt in 0..IDENTITY_ATTEMPTS {
        let appender = match cache {
            Some(appender) => appender,
            None => {
                #[cfg(test)]
                count_open();
                let sidecar = open_sidecar(key)?;
                cache.insert(LiveAppender {
                    key: key.to_path_buf(),
                    sidecar,
                    data: open_data(live)?,
                })
            }
        };
        acquire_file(&appender.sidecar, LiveLockWait::Block, None)?;
        let held = HeldLock(&appender.sidecar);
        if !same_file(&appender.sidecar, &sidecar).map_err(lock_io)? {
            // Another process replaced or removed the sidecar while this
            // handle was cached. Its lock no longer excludes anyone.
            held.release()?;
            *cache = None;
            continue;
        }
        if !same_file(&appender.data, live).map_err(data_io)? {
            appender.data = open_data(live)?;
            if !same_file(&appender.data, live).map_err(data_io)? {
                held.release()?;
                *cache = None;
                continue;
            }
        }
        let written = crate::jsonl::write_record_line_to(&mut appender.data, line);
        let released = held.release();
        written?;
        return released;
    }
    Err(VyaneError::new(
        ErrorKind::Io,
        "live ledger lock file changed while appending",
    ))
}

/// Unlocks the sidecar on every exit, including `?` and panic.
#[cfg(any(unix, windows))]
struct HeldLock<'a>(&'a File);

#[cfg(any(unix, windows))]
impl HeldLock<'_> {
    fn release(self) -> Result<()> {
        let result = FileExt::unlock(self.0).map_err(lock_io);
        std::mem::forget(self);
        result
    }
}

#[cfg(any(unix, windows))]
impl Drop for HeldLock<'_> {
    fn drop(&mut self) {
        let _ = FileExt::unlock(self.0);
    }
}

#[cfg(any(unix, windows))]
fn open_data(live: &Path) -> Result<File> {
    #[cfg(test)]
    count_open();
    crate::jsonl::open_live_for_append(live).map_err(data_io)
}

#[cfg(test)]
thread_local! {
    /// Sidecar and data opens made by appends on this thread.
    static APPEND_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn count_open() {
    APPEND_OPENS.with(|opens| opens.set(opens.get() + 1));
}

#[cfg(any(unix, windows))]
fn data_io(err: std::io::Error) -> VyaneError {
    VyaneError::from(err)
}

/// Whether the open `file` is still the file `path` resolves to now.
///
/// A missing path is not the same file. Symlinks are followed, as the opens
/// that created the handles follow them.
#[cfg(any(unix, windows))]
pub(crate) fn same_file(file: &File, path: &Path) -> std::io::Result<bool> {
    same_file_at(file, path, true)
}

/// Whether the open `file` is still the regular file named by `path` itself.
///
/// A symlink or junction now at the leaf is a different file, so a caller
/// that opened the handle without following links reopens (and refuses) it.
#[cfg(any(unix, windows))]
pub(crate) fn same_file_nofollow(file: &File, path: &Path) -> std::io::Result<bool> {
    same_file_at(file, path, false)
}

#[cfg(unix)]
fn same_file_at(file: &File, path: &Path, follow: bool) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let named = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let named = match named {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !named.file_type().is_file() {
        return Ok(false);
    }
    let open = file.metadata()?;
    Ok(open.dev() == named.dev() && open.ino() == named.ino())
}

/// The path is opened for attributes only (no read or write access, all
/// sharing allowed), so the probe cannot block another writer and closing it
/// does not count as a modifying close. Without `follow`, a link at the leaf
/// is opened as itself and so never matches the cached file.
#[cfg(windows)]
fn same_file_at(file: &File, path: &Path, follow: bool) -> std::io::Result<bool> {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_READ_ATTRIBUTES`: enough for `GetFileInformationByHandle`.
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`: open a symlink or junction itself.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let mut options = OpenOptions::new();
    options.access_mode(FILE_READ_ATTRIBUTES);
    if !follow {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let probe = match options.open(path) {
        Ok(probe) => probe,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let identity = |handle: &File| {
        crate::event::win_file_id::handle_id(handle).map_err(|error| match error {
            crate::event::EventLogError::Io(io) => io,
            other => std::io::Error::other(other.to_string()),
        })
    };
    Ok(identity(file)? == identity(&probe)?)
}

impl LiveLockWait {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Timeout(limit) => Some(Instant::now() + limit),
            Self::Block | Self::Try => None,
        }
    }
}

fn busy() -> VyaneError {
    VyaneError::new(ErrorKind::Io, BUSY_MESSAGE)
}

fn process_registry() -> &'static Mutex<HashMap<PathBuf, Arc<Mutex<()>>>> {
    PROCESS_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn process_mutex(key: &Path) -> Arc<Mutex<()>> {
    let mut registry = match process_registry().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(existing) = registry.get(key) {
        return Arc::clone(existing);
    }
    let created = Arc::new(Mutex::new(()));
    registry.insert(key.to_path_buf(), Arc::clone(&created));
    created
}

fn acquire_process<'a>(
    mutex: &'a Mutex<()>,
    wait: LiveLockWait,
    deadline: Option<Instant>,
) -> Result<MutexGuard<'a, ()>> {
    match wait {
        LiveLockWait::Block => Ok(recover(mutex.lock())),
        LiveLockWait::Try => match mutex.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(busy()),
        },
        LiveLockWait::Timeout(_) => loop {
            match mutex.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {
                    if !sleep_until_retry(deadline) {
                        return Err(busy());
                    }
                }
            }
        },
    }
}

fn recover(result: std::sync::LockResult<MutexGuard<'_, ()>>) -> MutexGuard<'_, ()> {
    match result {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn acquire_file(file: &File, wait: LiveLockWait, deadline: Option<Instant>) -> Result<()> {
    match wait {
        LiveLockWait::Block => file
            .lock_exclusive()
            .map_err(|err| VyaneError::with_source(ErrorKind::Io, "lock live ledger", err)),
        LiveLockWait::Try => match file.try_lock_exclusive() {
            Ok(true) => Ok(()),
            Ok(false) => Err(busy()),
            Err(err) => Err(lock_io(err)),
        },
        LiveLockWait::Timeout(_) => loop {
            match file.try_lock_exclusive() {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    if !sleep_until_retry(deadline) {
                        return Err(busy());
                    }
                }
                Err(err) => return Err(lock_io(err)),
            }
        },
    }
}

fn lock_io(err: std::io::Error) -> VyaneError {
    VyaneError::with_source(ErrorKind::Io, "lock live ledger", err)
}

/// Sleep once when time remains before `deadline`.
///
/// Returns false when there is no deadline or it has already passed, so the
/// caller can fail without an extra wait. An uncontended acquire never calls
/// this.
fn sleep_until_retry(deadline: Option<Instant>) -> bool {
    let Some(deadline) = deadline else {
        return false;
    };
    let now = Instant::now();
    if now >= deadline {
        return false;
    }
    thread::sleep(POLL.min(deadline.saturating_duration_since(now)));
    true
}

fn open_sidecar(live: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    options
        .open(sidecar_path(live))
        .map_err(|err| VyaneError::with_source(ErrorKind::Io, "open live ledger lock", err))
}

fn sidecar_path(live: &Path) -> PathBuf {
    let file_name = live.file_name().unwrap_or(live.as_os_str());
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(file_name);
    lock_name.push(LOCK_SUFFIX);
    match live.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(lock_name),
        _ => PathBuf::from(lock_name),
    }
}

/// Canonical path used as the in-process lock key and as the sidecar's sibling.
///
/// An existing path is canonicalized so a symlink and its target share one
/// lock. A path that does not exist yet uses the canonical parent plus the
/// file name, which matches canonicalizing the regular file after it is created.
fn canonical_live_path(path: &Path) -> PathBuf {
    if path.exists()
        && let Ok(canonical) = fs::canonicalize(path)
    {
        return canonical;
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().unwrap_or(path.as_os_str());
    if let Ok(parent) = fs::canonicalize(parent) {
        return parent.join(name);
    }
    std::path::absolute(parent)
        .map(|parent| parent.join(name))
        .unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
#[must_use = "dropping the guard releases the in-process ledger lock"]
pub(crate) struct ProcessLockHold {
    release: std::sync::mpsc::Sender<()>,
    thread: Option<thread::JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for ProcessLockHold {
    fn drop(&mut self) {
        let _ = self.release.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Hold only the in-process mutex for `live` until the returned guard is dropped.
#[cfg(test)]
pub(crate) fn hold_process_lock(live: &Path) -> ProcessLockHold {
    let live = live.to_path_buf();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let thread = thread::spawn(move || {
        let key = canonical_live_path(&live);
        let process = process_mutex(&key);
        let guard = recover(process.lock());
        let _ = ready_tx.send(());
        let _ = release_rx.recv();
        drop(guard);
    });
    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(()) => ProcessLockHold {
            release: release_tx,
            thread: Some(thread),
        },
        Err(_) => {
            let _ = release_tx.send(());
            let _ = thread.join();
            panic!("timed out acquiring the in-process live ledger lock");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn missing_and_existing_file_share_one_canonical_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let before = canonical_live_path(&path);
        fs::write(&path, b"").unwrap();
        let after = canonical_live_path(&path);
        assert_eq!(before, after);
        let dotted = dir.path().join(".").join("ledger.jsonl");
        assert_eq!(canonical_live_path(&dotted), after);
        let sidecar = sidecar_path(&after);
        assert_eq!(
            sidecar.file_name().unwrap(),
            std::ffi::OsStr::new(".ledger.jsonl.vyane-lock")
        );
        assert_eq!(sidecar.parent().unwrap(), after.parent().unwrap());
        assert_ne!(
            sidecar.parent().unwrap().file_name().unwrap(),
            std::ffi::OsStr::new("history-archive")
        );
    }

    fn opens() -> usize {
        APPEND_OPENS.with(std::cell::Cell::get)
    }

    fn lines(path: &Path) -> Vec<String> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Regression bound for the cached appender: a hundred appends to one
    /// unchanged ledger open the sidecar and data file once each.
    #[cfg(any(unix, windows))]
    #[test]
    fn repeated_appends_reuse_the_open_handles() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let cache = Mutex::new(None);
        let before = opens();
        for index in 0..100 {
            append_line_cached(&path, &cache, format!("{index}\n").as_bytes()).unwrap();
        }
        assert_eq!(opens() - before, 2, "sidecar and data opened once each");
        let written = lines(&path);
        assert_eq!(written.len(), 100);
        assert_eq!(written[99], "99");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn cached_append_follows_a_replaced_or_removed_live_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let cache = Mutex::new(None);
        append_line_cached(&path, &cache, b"first\n").unwrap();

        // Rotation and `clean` replace the live file by rename or remove it
        // while this process still holds the old handle.
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, b"kept\n").unwrap();
        fs::rename(&replacement, &path).unwrap();
        append_line_cached(&path, &cache, b"second\n").unwrap();
        assert_eq!(lines(&path), ["kept", "second"]);

        fs::remove_file(&path).unwrap();
        append_line_cached(&path, &cache, b"third\n").unwrap();
        assert_eq!(lines(&path), ["third"]);

        // A torn tail written by someone else is still repaired.
        fs::write(&path, b"torn").unwrap();
        append_line_cached(&path, &cache, b"fourth\n").unwrap();
        assert_eq!(lines(&path), ["torn", "fourth"]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn cached_append_waits_on_a_replaced_sidecar() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let cache = Mutex::new(None);
        append_line_cached(&path, &cache, b"first\n").unwrap();

        // Another process replaces the sidecar and holds a lock on the new
        // one. The cached handle names the old file, so locking it alone
        // would not exclude that holder.
        let sidecar = sidecar_path(&canonical_live_path(&path));
        let fresh = dir.path().join("fresh-lock");
        fs::write(&fresh, b"").unwrap();
        fs::rename(&fresh, &sidecar).unwrap();
        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&sidecar)
            .unwrap();
        holder.lock_exclusive().unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer_path = path.clone();
        let writer = thread::spawn(move || {
            let result = append_line_cached(&writer_path, &cache, b"second\n");
            let _ = done_tx.send(());
            result
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "append must wait for the lock on the current sidecar"
        );
        FileExt::unlock(&holder).unwrap();
        writer.join().unwrap().unwrap();
        assert_eq!(lines(&path), ["first", "second"]);
    }

    #[test]
    fn rotation_wait_is_thirty_seconds() {
        assert_eq!(ROTATION_LOCK_WAIT, Duration::from_secs(30));
    }

    #[test]
    fn uncontended_timeout_does_not_wait() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        fs::write(&path, b"same\n").unwrap();
        let started = Instant::now();
        with_live_lock(
            &path,
            LiveLockWait::Timeout(Duration::from_secs(30)),
            || Ok(()),
        )
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(fs::read(&path).unwrap(), b"same\n");
        assert!(sidecar_path(&canonical_live_path(&path)).is_file());
    }

    #[test]
    fn timeout_returns_busy_without_running_the_body() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ledger.jsonl");
        fs::write(&path, b"keep\n").unwrap();
        let _hold = hold_process_lock(&path);
        let started = Instant::now();
        let mut ran = false;
        let err = with_live_lock(
            &path,
            LiveLockWait::Timeout(Duration::from_millis(200)),
            || {
                ran = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            !ran,
            "a busy process lock must not enter the critical section"
        );
        assert_eq!(err.kind, ErrorKind::Io);
        assert_eq!(err.message, "live ledger is busy");
        assert!(err.source.is_none());
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(100),
            "timeout returned too soon: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout waited too long: {elapsed:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"keep\n");
    }
}
