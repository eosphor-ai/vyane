use crate::snapshot::link;
use fs4::fs_std::FileExt;
use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    thread::sleep,
    time::Duration,
};
use uuid::Uuid;

fn lock_file(path: &Path, create: bool) -> io::Result<File> {
    let mut options = File::options();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(windows)]
    crate::sys_windows::no_follow(&mut options);
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || link(&meta) {
        return Err(io::Error::other("invalid lock file"));
    }
    Ok(file)
}

pub(crate) fn slot(dir: &Path) -> io::Result<File> {
    for i in 0..6 {
        let file = lock_file(&dir.join(format!("slot-{i}.lock")), true)?;
        if FileExt::try_lock_exclusive(&file)? {
            return Ok(file);
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

/// Serialize publication of run.lock with stale discovery. Never wait for a
/// running child while holding this lock.
pub(crate) struct Maintenance {
    _guard: File,
}
impl Maintenance {
    pub(crate) fn acquire(dir: &Path) -> io::Result<Self> {
        let file = lock_file(&dir.join("maintenance.lock"), true)?;
        FileExt::lock_exclusive(&file)?;
        Ok(Self { _guard: file })
    }
    pub(crate) fn start(
        &self,
        work: &Path,
        mkdir: impl FnOnce(&Path) -> io::Result<()>,
    ) -> io::Result<Run> {
        let path = work.join(Uuid::now_v7().to_string());
        mkdir(&path)?;
        let mut run = Run { path, lock: None };
        run.lock = Some(lock_file(&run.path.join(RUN_LOCK), true)?);
        FileExt::lock_exclusive(run.lock.as_ref().expect("opened"))?;
        Ok(run)
    }
    pub(crate) fn reap(&self, work: &Path) -> io::Result<usize> {
        let mut count = 0;
        for entry in fs::read_dir(work)? {
            let entry = entry?;
            let name = entry.file_name();
            if !name
                .to_str()
                .is_some_and(|s| Uuid::parse_str(s).is_ok_and(|u| u.to_string() == s))
            {
                continue;
            }
            if reap_one(&entry.path())? {
                count += 1;
            }
        }
        Ok(count)
    }
}

const RUN_LOCK: &str = "run.lock";

/// Remove one run directory unless its owner still holds run.lock.
///
/// run.lock is published under the maintenance lock, which the caller holds,
/// and `Run::drop` empties the directory before it releases and removes
/// run.lock. A run directory without run.lock is therefore either a crash
/// before publication or the empty tail of an owner's removal: neither holds
/// live data, so it is removed. The lock is never recreated here.
fn reap_one(path: &Path) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        // Removed by its owner after this scan listed it, or still delete
        // pending (Windows reports access denied). A later launch retries.
        Err(e) if gone(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.is_dir() || link(&meta) {
        return Err(io::Error::other("unexpected run directory"));
    }
    let lock = match lock_file(&path.join(RUN_LOCK), false) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        // Delete pending: the owner is removing it. A later launch retries.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(false),
        Err(e) => return Err(e),
    };
    if let Some(file) = &lock
        && !FileExt::try_lock_exclusive(file)?
    {
        return Ok(false);
    }
    remove(path)?;
    Ok(true)
}

fn gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
    )
}

pub(crate) struct Run {
    pub(crate) path: PathBuf,
    // Held until the rest of the directory is gone. Rust opens files with
    // FILE_SHARE_DELETE by default.
    lock: Option<File>,
}
impl Drop for Run {
    fn drop(&mut self) {
        // Empty the directory while still holding run.lock, so a concurrent
        // reap only ever sees a locked run or an empty directory.
        let _ = clear(&self.path);
        drop(self.lock.take());
        let _ = remove(&self.path);
    }
}

fn clear(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_name() == RUN_LOCK {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type()?;
        let result = if kind.is_dir() && !kind.is_symlink() {
            remove(&path)
        } else {
            fs::remove_file(&path).or_else(|_| fs::remove_dir(&path))
        };
        match result {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

fn remove(path: &Path) -> io::Result<()> {
    for delay in [20, 50, 150, 300] {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => sleep(Duration::from_millis(delay)),
        }
    }
    fs::remove_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn six_slots_and_only_stale_runs_reaped() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let mut held = (0..6).map(|_| slot(dir)).collect::<io::Result<Vec<_>>>()?;
        assert_eq!(
            slot(dir).expect_err("full").kind(),
            io::ErrorKind::WouldBlock
        );
        held.pop();
        held.push(slot(dir)?);
        let maintenance = Maintenance::acquire(dir)?;
        let run = maintenance.start(dir, |p| fs::create_dir(p))?;
        let stale = dir.join(Uuid::now_v7().to_string());
        fs::create_dir(&stale)?;
        File::create(stale.join("run.lock"))?;
        let leftover = stale.join("readonly");
        File::create(&leftover)?;
        let mut perms = fs::metadata(&leftover)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&leftover, perms)?;
        fs::create_dir(dir.join("unmanaged"))?;
        assert_eq!(maintenance.reap(dir)?, 1);
        assert!(run.path.exists() && !stale.exists() && dir.join("unmanaged").exists());
        let path = run.path.clone();
        drop(run);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn reap_skips_vanished_runs_and_never_recreates_run_lock() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path();
        // Listed by a scan, then removed by its owner before it was examined.
        assert!(!reap_one(&work.join(Uuid::now_v7().to_string()))?);
        // Crash residue from before run.lock was published is still reaped,
        // without a new run.lock being created inside it first.
        let residue = work.join(Uuid::now_v7().to_string());
        fs::create_dir(&residue)?;
        assert_eq!(
            lock_file(&residue.join(RUN_LOCK), false)
                .expect_err("absent")
                .kind(),
            io::ErrorKind::NotFound
        );
        assert!(!residue.join(RUN_LOCK).exists());
        assert!(reap_one(&residue)?);
        assert!(!residue.exists());
        // A live run is never touched.
        let maintenance = Maintenance::acquire(work)?;
        let run = maintenance.start(work, |p| fs::create_dir(p))?;
        fs::write(run.path.join("data"), b"live")?;
        assert_eq!(maintenance.reap(work)?, 0);
        assert_eq!(fs::read(run.path.join("data"))?, b"live");
        Ok(())
    }

    #[test]
    fn run_drop_empties_directory_before_releasing_run_lock() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let work = temp.path();
        let run = Maintenance::acquire(work)?.start(work, |p| fs::create_dir(p))?;
        let nested = run.path.join("nested");
        fs::create_dir(&nested)?;
        fs::write(nested.join("file"), b"x")?;
        let readonly = run.path.join("readonly");
        fs::write(&readonly, b"x")?;
        let mut perms = fs::metadata(&readonly)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&readonly, perms)?;
        clear(&run.path)?;
        // Only the still-held lock remains, so a reap that races the owner
        // sees either a locked run or an empty directory.
        let left = fs::read_dir(&run.path)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(left, [RUN_LOCK]);
        assert!(!FileExt::try_lock_exclusive(&lock_file(
            &run.path.join(RUN_LOCK),
            false
        )?)?);
        let path = run.path.clone();
        drop(run);
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn concurrent_run_removal_never_fails_reap() -> io::Result<()> {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let temp = tempfile::tempdir()?;
        let locks = temp.path().join("slots");
        let work = temp.path().join("work");
        fs::create_dir(&locks)?;
        fs::create_dir(&work)?;
        let done = Arc::new(AtomicBool::new(false));
        let reaper = {
            let (locks, work, done) = (locks.clone(), work.clone(), done.clone());
            std::thread::spawn(move || -> io::Result<usize> {
                let mut passes = 0;
                while !done.load(Ordering::Acquire) {
                    Maintenance::acquire(&locks)?
                        .reap(&work)
                        .map_err(|e| io::Error::new(e.kind(), format!("reap: {e}")))?;
                    passes += 1;
                }
                Ok(passes)
            })
        };
        let result = (|| -> io::Result<()> {
            let ctx = |what: &'static str| {
                move |e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"))
            };
            for _ in 0..40 {
                let run = Maintenance::acquire(&locks)
                    .and_then(|m| m.start(&work, |p| fs::create_dir(p)))
                    .map_err(ctx("start"))?;
                for d in 0..4 {
                    let dir = run.path.join(d.to_string());
                    fs::create_dir(&dir).map_err(ctx("mkdir"))?;
                    for f in 0..50 {
                        fs::write(dir.join(f.to_string()), b"snapshot").map_err(ctx("write"))?;
                    }
                }
                // A populated run is never reaped while its owner holds it.
                assert_eq!(fs::read_dir(run.path.join("3"))?.count(), 50);
                drop(run);
            }
            Ok(())
        })();
        done.store(true, Ordering::Release);
        let passes = reaper.join().expect("reaper thread")?;
        result?;
        assert!(passes > 0);
        assert_eq!(fs::read_dir(&work)?.count(), 0);
        Ok(())
    }
}
