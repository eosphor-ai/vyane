//! Operating-system sandbox policies and backend detection.
//!
//! This module is opt-in. Building a policy never starts a process.
//! [`crate::CodexAppServerHarness::with_sandbox_wrap`] applies a
//! [`SandboxWrapConfig`] to that adapter's resident child. Other adapters do
//! not. It holds four pieces:
//!
//! - [`seatbelt`]: a macOS Seatbelt (SBPL) profile generator and a
//!   `sandbox-exec` argv builder with a read-only and a restricted-writable
//!   workspace mode.
//! - [`landlock`]: a Linux Landlock ruleset description and validator. It is
//!   plain data, compiles on every host, and does not call the kernel.
//! - [`SandboxBackend`] and [`detect_sandbox_capabilities`]: an honest report
//!   of which OS mechanism this host offers. Windows reports Job Object process
//!   containment, which is not a filesystem or network sandbox.
//! - [`wrap`]: [`prepare_sandboxed_command`], an opt-in argv transform that
//!   wraps a subprocess with a policy. Disabled by default; when enabled it
//!   wraps with `sandbox-exec` on macOS and otherwise fails closed with
//!   [`SandboxError::UnsupportedBackend`] instead of running unconfined.
//!   [`crate::CommandSpec`], [`crate::ResidentChild::spawn_with_sandbox`], and
//!   [`crate::CodexAppServerHarness::with_sandbox_wrap`] apply that transform
//!   at spawn and do not start a child when preparation fails.
//!   `ResidentChild::spawn` does not take a sandbox configuration.
//!
//! Every path that reaches a policy goes through the same checks: it must be
//! non-empty valid UTF-8, absolute, free of control characters (NUL, newline,
//! and the rest of the `Cc` class), and free of `.` and `..` segments. Host
//! paths are then resolved with [`std::fs::canonicalize`]; a policy root whose
//! final component is a symlink is refused, and conflicts are checked on the
//! resolved paths so a link cannot point a writable root at a protected one.

pub mod landlock;
pub mod seatbelt;
pub mod wrap;

pub use wrap::{
    CommandProblem, SandboxError, SandboxPolicy, SandboxWrapConfig, SandboxedCommand,
    prepare_sandboxed_command,
};

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// A sandbox policy cannot be built. Callers must not run unconfined.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct SandboxPolicyError {
    message: String,
}

impl SandboxPolicyError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Network reach granted to a sandboxed child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkAccess {
    /// No network access. This is the default.
    #[default]
    Denied,
    /// Loopback only (`localhost` / `127.0.0.1` / `::1`).
    Loopback,
    /// Unrestricted network access. Must be chosen explicitly.
    Allowed,
}

/// How the workspace may be used by the sandboxed child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkspaceMode {
    /// The workspace and every other path are read-only.
    #[default]
    ReadOnly,
    /// The workspace and the explicitly named extra roots are writable.
    WritableWorkspace,
}

pub(crate) fn fingerprint_mode(mode: WorkspaceMode) -> &'static [u8] {
    match mode {
        WorkspaceMode::ReadOnly => b"read-only",
        WorkspaceMode::WritableWorkspace => b"writable",
    }
}

pub(crate) fn fingerprint_network(network: NetworkAccess) -> &'static [u8] {
    match network {
        NetworkAccess::Denied => b"denied",
        NetworkAccess::Loopback => b"loopback",
        NetworkAccess::Allowed => b"allowed",
    }
}

/// Credential locations under the home directory that policies refuse to read.
///
/// The list is closed and only names common, tool-neutral locations. A file
/// entry is matched as the path itself; a directory entry also covers
/// everything below it.
pub const SENSITIVE_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".azure",
    ".gnupg",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".config/gh",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
];

/// The sensitive locations under `home`, in [`SENSITIVE_HOME_SUBPATHS`] order.
pub fn sensitive_paths_under(home: &Path) -> Vec<PathBuf> {
    SENSITIVE_HOME_SUBPATHS
        .iter()
        .map(|rel| {
            rel.split('/')
                .fold(home.to_path_buf(), |acc, seg| acc.join(seg))
        })
        .collect()
}

/// Refuse text that could change meaning inside a policy language or argv.
///
/// The path must be non-empty UTF-8 without control characters, and must not
/// contain `.` or `..` segments or repeated separators. The check is lexical:
/// it does not touch the filesystem.
pub fn check_policy_path_text<'a>(
    raw: &'a Path,
    what: &str,
) -> Result<&'a str, SandboxPolicyError> {
    let text = raw.to_str().ok_or_else(|| {
        SandboxPolicyError::new(format!("{what} is not valid unicode: {}", raw.display()))
    })?;
    if text.is_empty() {
        return Err(SandboxPolicyError::new(format!("{what} is empty")));
    }
    if let Some(bad) = text.chars().find(|c| c.is_control()) {
        return Err(SandboxPolicyError::new(format!(
            "{what} contains control character U+{:04X}: {text:?}",
            u32::from(bad)
        )));
    }
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    let mut segments = text.split(separators);
    // A leading empty segment is the root separator itself.
    let _ = segments.next();
    let segments: Vec<&str> = segments.collect();
    let last = segments.len().saturating_sub(1);
    for (index, segment) in segments.iter().enumerate() {
        match *segment {
            "." | ".." => {
                return Err(SandboxPolicyError::new(format!(
                    "{what} is not normalized ({segment:?} segment): {text:?}"
                )));
            }
            // A single trailing separator is tolerated; any other empty
            // segment is a repeated separator.
            "" if index != last => {
                return Err(SandboxPolicyError::new(format!(
                    "{what} is not normalized (repeated separator): {text:?}"
                )));
            }
            _ => {}
        }
    }
    Ok(text)
}

/// Validate `raw` lexically and resolve it to an existing host directory.
///
/// The path must be absolute, pass [`check_policy_path_text`], and name an
/// existing directory that is not itself a symlink. The canonical path is
/// returned and must not be a filesystem root.
pub fn resolve_policy_dir(raw: &Path, what: &str) -> Result<PathBuf, SandboxPolicyError> {
    check_policy_path_text(raw, what)?;
    if !raw.is_absolute() {
        return Err(SandboxPolicyError::new(format!(
            "{what} must be absolute: {}",
            raw.display()
        )));
    }
    let meta = fs::symlink_metadata(raw).map_err(|err| {
        SandboxPolicyError::new(format!("cannot stat {what} {}: {err}", raw.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(SandboxPolicyError::new(format!(
            "{what} {} is a symlink; pass the resolved directory",
            raw.display()
        )));
    }
    let resolved = fs::canonicalize(raw).map_err(|err| {
        SandboxPolicyError::new(format!("cannot resolve {what} {}: {err}", raw.display()))
    })?;
    if !resolved.is_dir() {
        return Err(SandboxPolicyError::new(format!(
            "{what} {} is not a directory",
            raw.display()
        )));
    }
    check_policy_path_text(&resolved, what)?;
    if resolved.parent().is_none() {
        return Err(SandboxPolicyError::new(format!(
            "{what} {} is the filesystem root",
            resolved.display()
        )));
    }
    Ok(resolved)
}

/// Resolve `home` when it exists; otherwise keep it as given.
pub(crate) fn resolve_home(home: &Path) -> Result<PathBuf, SandboxPolicyError> {
    check_policy_path_text(home, "home directory")?;
    if !home.is_absolute() {
        return Err(SandboxPolicyError::new(format!(
            "home directory must be absolute: {}",
            home.display()
        )));
    }
    match fs::canonicalize(home) {
        Ok(resolved) => {
            check_policy_path_text(&resolved, "home directory")?;
            Ok(resolved)
        }
        Err(_) => Ok(home.to_path_buf()),
    }
}

/// True when `a` and `b` are the same path or one lies below the other.
pub(crate) fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// The OS mechanism a sandbox can rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SandboxBackend {
    /// Linux bubblewrap mount namespace (see [`crate::readonly_view`]).
    Bubblewrap,
    /// Linux Landlock LSM (see [`landlock`]).
    Landlock,
    /// macOS Seatbelt through `sandbox-exec` (see [`seatbelt`]).
    Seatbelt,
    /// Windows AppContainer with a read-only workspace snapshot, 4-principal
    /// protected DACL, off-screen desktop, and kill-on-close Job Object.
    WindowsAppContainer,
    /// Windows Job Object: process-tree containment only. It does not limit
    /// filesystem or network access.
    WindowsJobObject,
}

impl SandboxBackend {
    /// Stable lowercase token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bubblewrap => "bubblewrap",
            Self::Landlock => "landlock",
            Self::Seatbelt => "seatbelt",
            Self::WindowsAppContainer => "windows_appcontainer",
            Self::WindowsJobObject => "windows_job_object",
        }
    }

    /// True when the backend can confine filesystem access.
    pub fn confines_filesystem(self) -> bool {
        !matches!(self, Self::WindowsJobObject)
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One backend found on this host and what it can enforce here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapability {
    /// The mechanism.
    pub backend: SandboxBackend,
    /// Filesystem access can be confined.
    pub filesystem: bool,
    /// Network access can be confined by this crate's policy for it.
    pub network: bool,
    /// The whole process tree can be contained and killed together.
    pub process_tree: bool,
    /// Where the evidence came from.
    pub detail: String,
}

/// Host operating system family for [`SandboxProbe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    /// Linux.
    Linux,
    /// macOS.
    MacOs,
    /// Windows.
    Windows,
    /// Anything else. No backend is reported.
    Other,
}

impl HostOs {
    /// The family this binary was compiled for.
    pub fn current() -> Self {
        if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Other
        }
    }
}

/// Inputs to [`detect_sandbox_capabilities_with`]. Nothing here is spawned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxProbe {
    /// Operating system family.
    pub os: HostOs,
    /// `PATH` value searched for `bwrap`.
    pub search_path: Option<OsString>,
    /// Contents of the kernel LSM list (`/sys/kernel/security/lsm`).
    pub lsm_list: Option<String>,
    /// Whether `/usr/bin/sandbox-exec` is an executable file.
    pub sandbox_exec_present: bool,
}

impl SandboxProbe {
    /// Read the probe inputs from this host. Unreadable inputs are `None`.
    pub fn from_host() -> Self {
        let os = HostOs::current();
        Self {
            os,
            search_path: std::env::var_os("PATH"),
            lsm_list: if os == HostOs::Linux {
                fs::read_to_string("/sys/kernel/security/lsm").ok()
            } else {
                None
            },
            sandbox_exec_present: os == HostOs::MacOs
                && is_executable_file(Path::new(seatbelt::SANDBOX_EXEC)),
        }
    }
}

/// The backends this host offers, from [`SandboxProbe::from_host`].
pub fn detect_sandbox_capabilities() -> Vec<SandboxCapability> {
    detect_sandbox_capabilities_with(&SandboxProbe::from_host())
}

/// Three-dimension enforcement contract reported for a sandbox backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnforcementDimensions {
    /// Filesystem access can be confined.
    pub filesystem: bool,
    /// Network access can be confined by this crate's policy for it.
    pub network: bool,
    /// The whole process tree can be contained and killed together.
    pub process_tree: bool,
}

/// Honest enforcement dimensions for [`SandboxBackend::WindowsAppContainer`].
///
/// Outbound `internetClient` traffic is permitted for model API calls while
/// host loopback remains blocked, so network confinement is never claimed.
#[must_use]
pub const fn windows_appcontainer_dimensions() -> EnforcementDimensions {
    EnforcementDimensions {
        filesystem: true,
        network: false,
        process_tree: true,
    }
}

fn build_windows_appcontainer_capability() -> SandboxCapability {
    let dims = windows_appcontainer_dimensions();
    SandboxCapability {
        backend: SandboxBackend::WindowsAppContainer,
        filesystem: dims.filesystem,
        network: dims.network,
        process_tree: dims.process_tree,
        detail: "Windows AppContainer read-only snapshot profile ready".to_string(),
    }
}

/// Probe whether the read-only Windows AppContainer profile rooted at `root` is
/// registered, initialized, and ready for [`crate::AgyHarness`] execution.
///
/// This probe is strictly read-only: it never creates directories or registers
/// an AppContainer profile. On non-Windows hosts it fails closed with
/// [`std::io::ErrorKind::Unsupported`].
pub fn probe_windows_appcontainer(root: &Path) -> std::io::Result<Option<SandboxCapability>> {
    let profile = vyane_win_sandbox::resolve_active_profile()?;
    probe_windows_appcontainer_with_profile(root, &profile)
}

/// Profile-scoped read-only probe for [`SandboxBackend::WindowsAppContainer`].
pub fn probe_windows_appcontainer_with_profile(
    root: &Path,
    profile: &str,
) -> std::io::Result<Option<SandboxCapability>> {
    if !vyane_win_sandbox::check_available_with_profile(root, profile)? {
        return Ok(None);
    }
    Ok(Some(build_windows_appcontainer_capability()))
}

/// The backends described by `probe`. Absent evidence means absent backend.
pub fn detect_sandbox_capabilities_with(probe: &SandboxProbe) -> Vec<SandboxCapability> {
    let mut found = Vec::new();
    match probe.os {
        HostOs::Linux => {
            if let Some(bwrap) = find_on_path(probe.search_path.as_deref(), "bwrap") {
                found.push(SandboxCapability {
                    backend: SandboxBackend::Bubblewrap,
                    filesystem: true,
                    // The read-only view does not unshare the network.
                    network: false,
                    process_tree: true,
                    detail: format!("bwrap at {}", bwrap.display()),
                });
            }
            let landlock = probe
                .lsm_list
                .as_deref()
                .is_some_and(|list| list.trim().split(',').any(|lsm| lsm.trim() == "landlock"));
            if landlock {
                found.push(SandboxCapability {
                    backend: SandboxBackend::Landlock,
                    filesystem: true,
                    // The ABI version is not probed, so network rules (ABI 4)
                    // are not claimed.
                    network: false,
                    process_tree: false,
                    detail: "landlock listed in the kernel LSM list".to_string(),
                });
            }
        }
        HostOs::MacOs => {
            if probe.sandbox_exec_present {
                found.push(SandboxCapability {
                    backend: SandboxBackend::Seatbelt,
                    filesystem: true,
                    network: true,
                    process_tree: false,
                    detail: format!("{} present", seatbelt::SANDBOX_EXEC),
                });
            }
        }
        HostOs::Windows => found.push(SandboxCapability {
            backend: SandboxBackend::WindowsJobObject,
            filesystem: false,
            network: false,
            process_tree: true,
            detail: "Job Object containment; no OS filesystem or network sandbox".to_string(),
        }),
        HostOs::Other => {}
    }
    found
}

fn find_on_path(search_path: Option<&OsStr>, name: &str) -> Option<PathBuf> {
    let search_path = search_path.filter(|path| !path.is_empty())?;
    std::env::split_paths(search_path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn text_check_rejects_control_characters_and_unnormalized_segments() {
        for bad in [
            "/a/b\0c",
            "/a/b\nc",
            "/a/b\rc",
            "/a/\u{1b}[0m",
            "/a/\u{7f}",
            "/a/../b",
            "/a/./b",
            "/a/..",
            "/a//b",
            "",
        ] {
            assert!(
                check_policy_path_text(Path::new(bad), "path").is_err(),
                "{bad:?} must be refused"
            );
        }
        for good in [
            "/a/b", "/a/b/", "/a/b c", "/a/\"q\"", "/a/(x)", "/a/..b", "/a/.b",
        ] {
            assert_eq!(
                check_policy_path_text(Path::new(good), "path").unwrap(),
                good
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_refuses_relative_missing_files_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        assert!(resolve_policy_dir(Path::new("relative/dir"), "dir").is_err());
        assert!(resolve_policy_dir(&root.join("missing"), "dir").is_err());
        let file = root.join("f");
        fs::write(&file, b"x").unwrap();
        assert!(resolve_policy_dir(&file, "dir").is_err());
        assert_eq!(resolve_policy_dir(&root, "dir").unwrap(), root);
        #[cfg(unix)]
        {
            let link = root.join("link");
            std::os::unix::fs::symlink(&root, &link).unwrap();
            let err = resolve_policy_dir(&link, "dir").unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
        }
    }

    #[test]
    fn sensitive_paths_cover_standard_credential_locations() {
        let home = Path::new("/home/alice");
        let paths = sensitive_paths_under(home);
        assert!(paths.contains(&home.join(".ssh")));
        assert!(paths.contains(&home.join(".aws")));
        assert!(paths.contains(&home.join(".config").join("gcloud")));
        assert_eq!(paths.len(), SENSITIVE_HOME_SUBPATHS.len());
    }

    fn probe(os: HostOs) -> SandboxProbe {
        SandboxProbe {
            os,
            search_path: None,
            lsm_list: None,
            sandbox_exec_present: false,
        }
    }

    #[test]
    fn windows_reports_job_object_and_no_filesystem_sandbox() {
        let caps = detect_sandbox_capabilities_with(&probe(HostOs::Windows));
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].backend, SandboxBackend::WindowsJobObject);
        assert!(!caps[0].filesystem);
        assert!(!caps[0].network);
        assert!(caps[0].process_tree);
        assert!(!SandboxBackend::WindowsJobObject.confines_filesystem());
        assert_eq!(
            SandboxBackend::WindowsAppContainer.as_str(),
            "windows_appcontainer"
        );
        assert!(SandboxBackend::WindowsAppContainer.confines_filesystem());
    }

    #[test]
    fn windows_appcontainer_dimensions_honestly_report_no_network_confinement() {
        let dims = windows_appcontainer_dimensions();
        assert!(dims.filesystem);
        assert!(!dims.network);
        assert!(dims.process_tree);

        let cap = build_windows_appcontainer_capability();
        assert_eq!(cap.backend, SandboxBackend::WindowsAppContainer);
        assert!(cap.filesystem);
        assert!(!cap.network);
        assert!(cap.process_tree);
    }

    #[cfg(windows)]
    #[test]
    fn windows_appcontainer_probe_is_read_only_when_uninitialized() {
        let tmp = tempfile::tempdir().unwrap();
        let absent = tmp.path().join("ac-uninitialized");
        assert_eq!(probe_windows_appcontainer(&absent).unwrap(), None);
        assert!(!absent.exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_appcontainer_probe_returns_unsupported_without_writing() {
        let tmp = tempfile::tempdir().unwrap();
        let absent = tmp.path().join("ac-unsupported");
        let err = probe_windows_appcontainer(&absent).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(!absent.exists());
    }

    #[test]
    fn macos_reports_seatbelt_only_when_sandbox_exec_exists() {
        assert!(detect_sandbox_capabilities_with(&probe(HostOs::MacOs)).is_empty());
        let mut with = probe(HostOs::MacOs);
        with.sandbox_exec_present = true;
        let caps = detect_sandbox_capabilities_with(&with);
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].backend, SandboxBackend::Seatbelt);
        assert!(caps[0].filesystem && caps[0].network);
    }

    #[test]
    fn linux_reports_landlock_from_lsm_list_and_never_claims_absent_backends() {
        assert!(detect_sandbox_capabilities_with(&probe(HostOs::Linux)).is_empty());
        let mut with = probe(HostOs::Linux);
        with.lsm_list = Some("lockdown,capability,yama,apparmor\n".to_string());
        assert!(detect_sandbox_capabilities_with(&with).is_empty());
        with.lsm_list = Some("lockdown,capability,landlock,yama\n".to_string());
        let caps = detect_sandbox_capabilities_with(&with);
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].backend, SandboxBackend::Landlock);
        assert!(
            !caps[0].network,
            "ABI is not probed; network is not claimed"
        );
        // An empty or relative PATH never finds bwrap.
        with.search_path = Some(OsString::from(""));
        assert!(
            !detect_sandbox_capabilities_with(&with)
                .iter()
                .any(|cap| cap.backend == SandboxBackend::Bubblewrap)
        );
        assert!(detect_sandbox_capabilities_with(&probe(HostOs::Other)).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn linux_reports_bubblewrap_found_on_path() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let bwrap = tmp.path().join("bwrap");
        fs::write(&bwrap, b"#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&bwrap, fs::Permissions::from_mode(0o755)).unwrap();
        let mut with = probe(HostOs::Linux);
        with.search_path = Some(tmp.path().as_os_str().to_owned());
        let caps = detect_sandbox_capabilities_with(&with);
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].backend, SandboxBackend::Bubblewrap);
        assert!(caps[0].filesystem && !caps[0].network);
    }

    #[test]
    fn host_probe_matches_the_compiled_platform() {
        let caps = detect_sandbox_capabilities();
        match HostOs::current() {
            HostOs::Windows => assert_eq!(caps[0].backend, SandboxBackend::WindowsJobObject),
            HostOs::MacOs => assert!(
                caps.iter()
                    .all(|cap| cap.backend == SandboxBackend::Seatbelt)
            ),
            HostOs::Linux => assert!(caps.iter().all(|cap| matches!(
                cap.backend,
                SandboxBackend::Bubblewrap | SandboxBackend::Landlock
            ))),
            HostOs::Other => assert!(caps.is_empty()),
        }
    }
}
