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

/// Fixed production AppContainer profile moniker for `agy`.
pub const DEFAULT_PROFILE: &str = "vyane.agy";

/// Prefix required for disposable AppContainer profiles used by isolated tests.
pub const TEST_PROFILE_PREFIX: &str = "vyane.agy.test.";

/// Environment variable selecting an isolated `vyane.agy.test.<uuid>` profile
/// during subprocess integration tests. Arbitrary profile names are rejected.
pub const TEST_PROFILE_ENV: &str = "VYANE_AGY_AC_TEST_PROFILE";

/// Environment variable overriding the sandbox filesystem root directory.
pub const ROOT_ENV: &str = "VYANE_AGY_AC_ROOT";

/// CLI flag appended by the AppContainer launcher to pass the read-only
/// workspace snapshot directory to `agy`.
pub const SNAPSHOT_DIR_ARG: &str = "--add-dir";

fn is_canonical_lower_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    for (index, byte) in value.bytes().enumerate() {
        let valid = match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'),
        };
        if !valid {
            return false;
        }
    }
    true
}

/// Validate an AppContainer profile name against the strict allowlist:
/// exact `"vyane.agy"` or `"vyane.agy.test.<canonical-lowercase-uuid>"`.
pub fn validate_profile_name(name: &str) -> io::Result<&str> {
    if name == DEFAULT_PROFILE {
        return Ok(name);
    }
    if let Some(suffix) = name.strip_prefix(TEST_PROFILE_PREFIX)
        && is_canonical_lower_uuid(suffix)
    {
        return Ok(name);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "AppContainer profile must be 'vyane.agy' or 'vyane.agy.test.<uuid>'",
    ))
}

/// Resolve the active AppContainer profile name from `VYANE_AGY_AC_TEST_PROFILE`
/// when set and non-empty, otherwise [`DEFAULT_PROFILE`].
///
/// A non-empty `VYANE_AGY_AC_TEST_PROFILE` must strictly match
/// `vyane.agy.test.<canonical-lowercase-uuid>`.
pub fn resolve_active_profile() -> io::Result<String> {
    resolve_profile_from_override(std::env::var_os(TEST_PROFILE_ENV).as_deref())
}

/// Resolve the active AppContainer profile name from an optional environment
/// override value.
pub fn resolve_profile_from_override(raw: Option<&std::ffi::OsStr>) -> io::Result<String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_PROFILE.to_owned());
    };
    if raw.is_empty() {
        return Ok(DEFAULT_PROFILE.to_owned());
    }
    let text = raw.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VYANE_AGY_AC_TEST_PROFILE must be valid UTF-8",
        )
    })?;
    if !text.starts_with(TEST_PROFILE_PREFIX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VYANE_AGY_AC_TEST_PROFILE must match 'vyane.agy.test.<uuid>'",
        ));
    }
    validate_profile_name(text).map(ToOwned::to_owned)
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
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

/// Read-only health inspection summary for `doctor`. Never reads or returns
/// credential contents.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Diagnostics {
    pub status: Status,
    pub sddl_valid: bool,
    pub orphan_workdirs: usize,
    pub token_leak_hits: usize,
    pub error: Option<String>,
}

/// Outcome of `uninstall`: both fields are `false` when neither the root
/// directory nor the AppContainer profile existed.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallOutcome {
    pub profile_deleted: bool,
    pub root_removed: bool,
}

/// Arguments omit the program, prompt and workspace. The launcher supplies
/// `--add-dir` pointing at the snapshot. Send the prompt on stdin.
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

    /// Wait up to `timeout` without consuming or terminating the job when the
    /// child is still running. Dropping `Child` afterwards terminates the job.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<Option<u32>> {
        #[cfg(windows)]
        {
            match self.inner.process.wait(timeout) {
                Ok(code) => Ok(Some(code)),
                Err(err) if err.kind() == io::ErrorKind::TimedOut => Ok(None),
                Err(err) => Err(err),
            }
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

pub fn check_available_with_profile(root: &Path, profile: &str) -> io::Result<bool> {
    Ok(status_with_profile(root, profile)?.available())
}

pub fn doctor(root: &Path) -> io::Result<Status> {
    status(root)
}

pub fn doctor_with_profile(root: &Path, profile: &str) -> io::Result<Status> {
    status_with_profile(root, profile)
}

pub fn status(root: &Path) -> io::Result<Status> {
    let profile = resolve_active_profile()?;
    status_with_profile(root, &profile)
}

pub fn diagnose(root: &Path) -> io::Result<Diagnostics> {
    let profile = resolve_active_profile()?;
    diagnose_with_profile(root, &profile)
}

pub fn login(root: &Path, executable: &Path) -> io::Result<Child> {
    let profile = resolve_active_profile()?;
    login_with_profile(root, executable, &profile)
}

pub fn reap_stale_sandboxes(root: &Path) -> io::Result<usize> {
    let profile = resolve_active_profile()?;
    reap_stale_sandboxes_with_profile(root, &profile)
}

pub fn run_in_appcontainer(spec: &AppContainerSpec<'_>) -> io::Result<Child> {
    let profile = resolve_active_profile()?;
    run_in_appcontainer_with_profile(spec, &profile)
}

pub fn uninstall(root: &Path) -> io::Result<UninstallOutcome> {
    let profile = resolve_active_profile()?;
    uninstall_with_profile(root, &profile)
}

#[cfg(windows)]
pub use windows::{
    diagnose_with_profile, is_profile_registered, login_with_profile,
    reap_stale_sandboxes_with_profile, run_in_appcontainer_with_profile, status_with_profile,
    uninstall_with_profile,
};

#[cfg(not(windows))]
mod unsupported {
    use super::*;

    pub fn is_profile_registered(profile: &str) -> io::Result<bool> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn status_with_profile(_: &Path, profile: &str) -> io::Result<Status> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn diagnose_with_profile(_: &Path, profile: &str) -> io::Result<Diagnostics> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn login_with_profile(_: &Path, _: &Path, profile: &str) -> io::Result<Child> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn reap_stale_sandboxes_with_profile(_: &Path, profile: &str) -> io::Result<usize> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn run_in_appcontainer_with_profile(
        _: &AppContainerSpec<'_>,
        profile: &str,
    ) -> io::Result<Child> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn uninstall_with_profile(_: &Path, profile: &str) -> io::Result<UninstallOutcome> {
        validate_profile_name(profile)?;
        Err(io::ErrorKind::Unsupported.into())
    }
}
#[cfg(not(windows))]
pub use unsupported::*;

#[cfg(test)]
mod profile_validation_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn profile_allowlist_accepts_only_production_or_canonical_test_uuid() {
        assert_eq!(
            validate_profile_name("vyane.agy").expect("production profile"),
            "vyane.agy"
        );
        let valid_test = "vyane.agy.test.0193c5a0-1234-7000-8000-000000000001";
        assert_eq!(
            validate_profile_name(valid_test).expect("test profile"),
            valid_test
        );

        for bad in [
            "",
            "vyane",
            "vyane.agy.",
            "vyane.agy.other",
            "vyane.agy.test.",
            "vyane.agy.test.not-a-uuid",
            "vyane.agy.test.0193C5A0-1234-7000-8000-000000000001",
            "vyane.agy.test.0193c5a0123470008000000000000001",
            "vyane.agy.test.0193c5a0-1234-7000-8000-000000000001-extra",
            "Microsoft.Windows.ShellExperienceHost",
            "../vyane.agy",
        ] {
            assert_eq!(
                validate_profile_name(bad)
                    .expect_err("invalid profile")
                    .kind(),
                io::ErrorKind::InvalidInput,
                "expected {bad:?} to be rejected"
            );
        }

        assert_eq!(
            resolve_profile_from_override(None).expect("default profile"),
            "vyane.agy"
        );
        assert_eq!(
            resolve_profile_from_override(Some(OsStr::new(""))).expect("empty override"),
            "vyane.agy"
        );
        assert_eq!(
            resolve_profile_from_override(Some(OsStr::new(valid_test))).expect("valid override"),
            valid_test
        );
        // Env override cannot be set to arbitrary names or even bare "vyane.agy".
        for bad_override in ["vyane.agy", "Microsoft.Fake", "vyane.agy.test.invalid"] {
            assert_eq!(
                resolve_profile_from_override(Some(OsStr::new(bad_override)))
                    .expect_err("invalid override")
                    .kind(),
                io::ErrorKind::InvalidInput,
                "expected env override {bad_override:?} to be rejected"
            );
        }
    }
}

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
