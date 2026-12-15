//! Windows AppContainer isolation for a read-only workspace.
//!
//! Only explicit login initializes the persistent profile. Treat the executable,
//! root and arguments as trusted configuration. The workspace can be untrusted.
//! Runs share a profile and writable home, and can access the public Internet.
//! No isolation between simultaneous runs of the same user is claimed.

use std::{
    ffi::OsString,
    io::{self, PipeReader, PipeWriter},
    path::{Path, PathBuf},
    time::Duration,
};
use vyane_core::target::Sandbox;

#[cfg(any(test, windows))]
mod policy;
#[cfg(any(test, windows))]
mod slots;
#[cfg(any(test, windows))]
mod snapshot;
mod sys_windows;
#[cfg(windows)]
mod windows;

#[derive(Default, Debug)]
pub struct Status {
    pub registered: bool,
    pub initialized: bool,
    /// Presence of a known store file only. No credentials are read.
    pub login_store_present: bool,
    pub backup_exclusions: bool,
}
impl Status {
    pub fn available(&self) -> bool {
        self.registered && self.initialized && self.login_store_present && self.backup_exclusions
    }
}

/// Arguments omit the program, prompt and workspace. The launcher supplies
/// --workspace pointing at the snapshot. Send the prompt on stdin.
pub struct AppContainerSpec<'a> {
    pub root: &'a Path,
    pub executable: &'a Path,
    pub workspace: &'a Path,
    pub hide_paths: &'a [PathBuf],
    pub args: &'a [OsString],
    pub sandbox: Sandbox,
}

/// Dropping a child terminates the entire job. Drain both output pipes
/// concurrently and drop the stdin writer before waiting.
pub struct Child {
    pub stdin: Option<PipeWriter>,
    pub stdout: Option<PipeReader>,
    pub stderr: Option<PipeReader>,
    #[cfg(windows)]
    inner: windows::Active,
}
impl Child {
    /// Consumes the guard. A timeout also terminates the entire job.
    pub fn wait(self, timeout: Duration) -> io::Result<u32> {
        #[cfg(windows)]
        {
            drop(self.stdin);
            self.inner.process.wait(timeout)
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

pub fn check_available(root: &Path) -> io::Result<bool> {
    Ok(status(root)?.available())
}
pub fn doctor(root: &Path) -> io::Result<Status> {
    status(root)
}

#[cfg(windows)]
pub use windows::{login, reap_stale_sandboxes, run_in_appcontainer, status};

#[cfg(not(windows))]
mod unsupported {
    use super::*;
    pub fn status(_: &Path) -> io::Result<Status> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn login(_: &Path, _: &Path) -> io::Result<Child> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn reap_stale_sandboxes(_: &Path) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn run_in_appcontainer(_: &AppContainerSpec<'_>) -> io::Result<Child> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[cfg(not(windows))]
pub use unsupported::*;

#[cfg(all(test, not(windows)))]
#[test]
fn unsupported_never_initializes() {
    assert_eq!(
        check_available(Path::new("."))
            .expect_err("unsupported")
            .kind(),
        io::ErrorKind::Unsupported
    );
}
