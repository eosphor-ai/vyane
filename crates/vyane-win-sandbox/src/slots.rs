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

fn lock_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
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
        let file = lock_file(&dir.join(format!("slot-{i}.lock")))?;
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
        let file = lock_file(&dir.join("maintenance.lock"))?;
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
        run.lock = Some(lock_file(&run.path.join("run.lock"))?);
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
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_dir() || link(&meta) {
                return Err(io::Error::other("unexpected run directory"));
            }
            let file = lock_file(&path.join("run.lock"))?;
            if FileExt::try_lock_exclusive(&file)? {
                remove(&path)?;
                count += 1;
            }
        }
        Ok(count)
    }
}

pub(crate) struct Run {
    pub(crate) path: PathBuf,
    // Held through removal. Rust opens files with FILE_SHARE_DELETE by default.
    lock: Option<File>,
}
impl Drop for Run {
    fn drop(&mut self) {
        let _ = remove(&self.path);
    }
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
}
