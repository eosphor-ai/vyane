//! Binary presence/executability probe for [`vyane_core::Harness::available`].
//!
//! `available()` must NOT run a task — it only answers "is this CLI present and
//! runnable on this machine?". We resolve the binary name against `PATH` (and,
//! if the name is a path, check that path directly) via
//! [`vyane_core::binaries`] without spawning it.
//!
//! [`probe_harness`] and [`probe_binary`] give the same answer with a closed
//! reason. They apply the launch rules too: on Windows a `.cmd`/`.bat` file
//! only counts when [`vyane_core::binaries::resolve_launch_with_path`] can
//! unwrap it to a direct executable for any argument. They never execute the
//! file they find.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use vyane_core::binaries::{
    IS_WINDOWS, LaunchKind, has_path_separator, resolve_executable_path, resolve_launch_with_path,
    which,
};

/// Named CLI harnesses and the program name each adapter launches by default.
///
/// Every entry matches the adapter's own default binary; a unit test keeps
/// them in step.
pub const PROBED_HARNESS_BINARIES: &[(&str, &str)] = &[
    ("claude-code", "claude"),
    ("codex-cli", "codex"),
    ("cursor-cli", "cursor-agent"),
    ("grok-build", "grok"),
    ("agy", "agy"),
    ("opencode", "opencode"),
    ("kimi-code", "kimi"),
    ("codebuddy", "codebuddy"),
];

/// Argument a forwarding shim must accept for the probe to report it usable.
/// It holds characters `cmd.exe` would re-parse, the same way a task prompt
/// can, so only a shim that unwraps to a direct executable passes.
const PROBE_UNSAFE_ARGUMENT: &str = "probe \"%PATH%\" & | < > ^ !\n";

/// Script-host or interpreter wrappers that Windows cannot launch directly.
const WINDOWS_SCRIPT_WRAPPER_EXTENSIONS: &[&str] = &[
    "ps1", "js", "mjs", "cjs", "jse", "vbs", "vbe", "wsf", "wsh", "sh", "py",
];

/// Closed outcome of a binary probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryProbeReason {
    /// A directly launchable executable was found.
    Found,
    /// A Windows `.cmd`/`.bat` shim that unwraps to a direct executable.
    ForwardingShim,
    /// A recognized Windows vendor `.cmd` launcher (such as Cursor CLI)
    /// unwrapped directly to its bundled runtime executable and fixed script.
    VendorLauncher,
    /// A Windows `.cmd`/`.bat` file that cannot be unwrapped. Launching it
    /// would hand task text to `cmd.exe`, so Vyane refuses such arguments.
    BatchWrapperRefused,
    /// Windows: only a script wrapper (such as `.ps1`, `.js`, or an
    /// extensionless shell script) carries the name. These are never launched.
    ScriptWrapperOnly,
    /// POSIX: a file with the name exists on `PATH` without an execute bit.
    NotExecutable,
    /// Nothing with the name was found.
    NotFound,
    /// The adapter does not run on this operating system.
    UnsupportedPlatform,
    /// The binary was found but the sandbox the adapter requires is missing.
    SandboxUnavailable,
}

impl BinaryProbeReason {
    /// Stable snake_case token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::ForwardingShim => "forwarding_shim",
            Self::VendorLauncher => "vendor_launcher",
            Self::BatchWrapperRefused => "batch_wrapper_refused",
            Self::ScriptWrapperOnly => "script_wrapper_only",
            Self::NotExecutable => "not_executable",
            Self::NotFound => "not_found",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::SandboxUnavailable => "sandbox_unavailable",
        }
    }

    /// Whether this outcome means the adapter can launch the binary.
    #[must_use]
    pub const fn available(self) -> bool {
        matches!(
            self,
            Self::Found | Self::ForwardingShim | Self::VendorLauncher
        )
    }
}

/// Result of probing one binary name. Paths are local host facts; callers
/// decide whether to show them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryProbe {
    pub reason: BinaryProbeReason,
    /// The file that was found (for a shim, the shim itself).
    pub path: Option<PathBuf>,
    /// The executable a forwarding shim unwraps to.
    pub target: Option<PathBuf>,
}

impl BinaryProbe {
    fn reason(reason: BinaryProbeReason, path: Option<PathBuf>) -> Self {
        Self {
            reason,
            path,
            target: None,
        }
    }

    /// Whether the adapter can launch the binary.
    #[must_use]
    pub const fn available(&self) -> bool {
        self.reason.available()
    }
}

/// Probe one named harness from [`PROBED_HARNESS_BINARIES`] on the process
/// `PATH`, or `None` for an unknown name. Runs no subprocess.
#[must_use]
pub fn probe_harness(harness: &str) -> Option<BinaryProbe> {
    let (_, bin) = PROBED_HARNESS_BINARIES
        .iter()
        .find(|(name, _)| *name == harness)?;
    let probe = probe_binary(bin);
    if harness == "agy" {
        // Mirrors `AgyHarness::available`: Linux only, and bubblewrap must exist.
        if !cfg!(target_os = "linux") {
            return Some(BinaryProbe {
                reason: BinaryProbeReason::UnsupportedPlatform,
                target: None,
                ..probe
            });
        }
        if probe.available() && !probe_binary("bwrap").available() {
            return Some(BinaryProbe {
                reason: BinaryProbeReason::SandboxUnavailable,
                ..probe
            });
        }
    }
    Some(probe)
}

/// Probe `bin` on the process `PATH`. See [`probe_binary_with`].
#[must_use]
pub fn probe_binary(bin: &str) -> BinaryProbe {
    probe_binary_with(bin, None)
}

/// Probe `bin` on `path` (or the process `PATH` when `None`) with the lookup
/// and launch rules of [`vyane_core::binaries`]. Runs no subprocess: it only
/// inspects files and, for Windows batch files, parses them.
#[must_use]
pub fn probe_binary_with(bin: &str, path: Option<&OsStr>) -> BinaryProbe {
    if bin.is_empty() {
        return BinaryProbe::reason(BinaryProbeReason::NotFound, None);
    }
    let process_path = if path.is_none() {
        std::env::var_os("PATH")
    } else {
        None
    };
    let search = path.or(process_path.as_deref());
    let Some(found) = resolve_executable_with(bin, search) else {
        return probe_unlaunchable(bin, search);
    };
    if !(IS_WINDOWS && is_batch_path(&found)) {
        return BinaryProbe::reason(BinaryProbeReason::Found, Some(found));
    }
    let argv = [
        found.to_string_lossy().into_owned(),
        PROBE_UNSAFE_ARGUMENT.to_owned(),
    ];
    match resolve_launch_with_path(&argv, search) {
        Ok(plan) if !is_batch_path(Path::new(&plan.program)) => {
            let reason = match plan.kind {
                LaunchKind::VendorLauncher => BinaryProbeReason::VendorLauncher,
                LaunchKind::Direct | LaunchKind::ForwardingShim => {
                    BinaryProbeReason::ForwardingShim
                }
            };
            BinaryProbe {
                reason,
                path: Some(found),
                target: Some(PathBuf::from(plan.program)),
            }
        }
        _ => BinaryProbe::reason(BinaryProbeReason::BatchWrapperRefused, Some(found)),
    }
}

fn is_batch_path(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

/// Classify a name that has no launchable match.
fn probe_unlaunchable(bin: &str, search: Option<&OsStr>) -> BinaryProbe {
    let reason = if IS_WINDOWS {
        BinaryProbeReason::ScriptWrapperOnly
    } else {
        BinaryProbeReason::NotExecutable
    };
    let candidates: Vec<PathBuf> = if has_path_separator(bin) {
        unlaunchable_candidates(Path::new(bin))
    } else {
        search_dirs(search)
            .into_iter()
            .flat_map(|dir| unlaunchable_candidates(&dir.join(bin)))
            .collect()
    };
    match candidates.into_iter().find(|candidate| candidate.is_file()) {
        Some(found) => BinaryProbe::reason(reason, Some(found)),
        None => BinaryProbe::reason(BinaryProbeReason::NotFound, None),
    }
}

fn unlaunchable_candidates(base: &Path) -> Vec<PathBuf> {
    let mut out = vec![base.to_path_buf()];
    if IS_WINDOWS {
        out.extend(WINDOWS_SCRIPT_WRAPPER_EXTENSIONS.iter().map(|ext| {
            let mut name = OsString::from(base.as_os_str());
            name.push(".");
            name.push(ext);
            PathBuf::from(name)
        }));
    }
    out
}

/// Directories `which` would search: absolute entries only on Windows, every
/// non-empty entry on POSIX.
fn search_dirs(search: Option<&OsStr>) -> Vec<PathBuf> {
    let Some(search) = search else {
        return Vec::new();
    };
    std::env::split_paths(search)
        .filter(|dir| !dir.as_os_str().is_empty())
        .filter(|dir| !IS_WINDOWS || dir.is_absolute() || dir.has_root())
        .collect()
}

/// Whether `bin` is present and executable on this machine.
///
/// * If `bin` contains a path separator, that path is resolved via
///   [`vyane_core::binaries::resolve_executable_path`].
/// * Otherwise `PATH` is searched via [`vyane_core::binaries::which`] (on
///   Windows enforcing launchable `PATHEXT` extensions and never returning
///   implicit current-directory hits).
///
/// Runs no subprocess. Returns quickly; async only so it fits the trait's
/// `async fn available`.
pub(crate) async fn binary_available(bin: &str) -> bool {
    let bin = bin.to_string();
    // Filesystem checks are cheap and blocking; run them on a blocking thread so
    // we never stall the async runtime, and so the API stays `async`.
    tokio::task::spawn_blocking(move || resolve_executable(&bin).is_some())
        .await
        .unwrap_or(false)
}

/// Resolve `bin` to an executable path using the process `PATH`, or `None` if
/// not found.
pub(crate) fn resolve_executable(bin: &str) -> Option<PathBuf> {
    resolve_executable_with(bin, None)
}

/// Resolve `bin` to an executable path using `path` (or the process `PATH`
/// when `None`), or `None` if not found.
pub(crate) fn resolve_executable_with(bin: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    if bin.is_empty() {
        return None;
    }
    if has_path_separator(bin) {
        return resolve_executable_path(Path::new(bin));
    }
    which(bin, path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::ffi::OsString;
    use std::fs;

    use super::*;

    #[tokio::test]
    async fn missing_binary_is_unavailable() {
        assert!(!binary_available("definitely-not-a-real-binary-xyz-42").await);
    }

    #[tokio::test]
    async fn empty_name_is_unavailable() {
        assert!(!binary_available("").await);
        assert_eq!(resolve_executable_with("", None), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn present_executable_on_path_is_available() {
        // `sh` is guaranteed present and executable on any Unix.
        assert!(binary_available("sh").await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_path_to_executable_resolves() {
        assert!(binary_available("/bin/sh").await);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_executable_with_checks_execute_bit_on_posix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("probe-tool");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();

        let path_os = OsString::from(dir.path());
        assert_eq!(resolve_executable_with("probe-tool", Some(&path_os)), None);
        assert_eq!(
            resolve_executable_with(&script.to_string_lossy(), Some(&path_os)),
            None
        );

        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_executable_with("probe-tool", Some(&path_os)),
            Some(script.clone())
        );
        assert_eq!(
            resolve_executable_with(&script.to_string_lossy(), Some(&path_os)),
            Some(script)
        );
    }

    #[cfg(windows)]
    #[test]
    fn resolve_executable_with_enforces_windows_pathext_and_rejects_script_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("tool");
        fs::write(&plain, "#!/bin/sh\n").unwrap();
        let js = dir.path().join("tool.js");
        fs::write(&js, "// not launchable\n").unwrap();

        let path_os = OsString::from(dir.path());
        assert_eq!(resolve_executable_with("tool", Some(&path_os)), None);
        assert_eq!(
            resolve_executable_with(&plain.to_string_lossy(), Some(&path_os)),
            None
        );
        assert_eq!(
            resolve_executable_with(&js.to_string_lossy(), Some(&path_os)),
            None
        );

        let cmd = dir.path().join("tool.cmd");
        fs::write(&cmd, "@echo off\r\n").unwrap();
        assert_eq!(
            resolve_executable_with("tool", Some(&path_os)),
            Some(cmd.clone())
        );
        assert_eq!(
            resolve_executable_with(&plain.to_string_lossy(), Some(&path_os)),
            Some(cmd)
        );
    }

    #[test]
    fn probed_harness_table_matches_each_adapter_default_binary() {
        let defaults = [
            (
                "claude-code",
                format!("{:?}", crate::ClaudeCodeHarness::new()),
            ),
            ("codex-cli", format!("{:?}", crate::CodexCliHarness::new())),
            (
                "cursor-cli",
                format!("{:?}", crate::CursorCliHarness::new()),
            ),
            (
                "grok-build",
                format!("{:?}", crate::GrokBuildHarness::new()),
            ),
            ("agy", format!("{:?}", crate::AgyHarness::new())),
            ("opencode", format!("{:?}", crate::OpencodeHarness::new())),
            ("kimi-code", format!("{:?}", crate::KimiCodeHarness::new())),
            ("codebuddy", format!("{:?}", crate::CodebuddyHarness::new())),
        ];
        assert_eq!(defaults.len(), PROBED_HARNESS_BINARIES.len());
        for (harness, debug) in defaults {
            let (_, bin) = PROBED_HARNESS_BINARIES
                .iter()
                .find(|(name, _)| *name == harness)
                .unwrap();
            assert!(
                debug.contains(&format!("bin: {bin:?}")),
                "{harness} adapter does not default to {bin}: {debug}"
            );
            let kind = vyane_core::HarnessKind::from(harness);
            assert!(kind.is_supported_cli(), "{harness}");
        }
        assert!(probe_harness("codex-app-server").is_none());
        assert!(probe_harness("not-a-harness").is_none());
    }

    #[test]
    fn probe_reports_not_found_for_missing_names() {
        let dir = tempfile::tempdir().unwrap();
        let path_os = OsString::from(dir.path());
        let probe = probe_binary_with("vyane-probe-missing", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::NotFound);
        assert!(!probe.available());
        assert_eq!(probe.path, None);
        assert_eq!(
            probe_binary_with("", Some(&path_os)).reason,
            BinaryProbeReason::NotFound
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_distinguishes_executable_from_non_executable_on_posix() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("probe-tool");
        fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
        let path_os = OsString::from(dir.path());

        let probe = probe_binary_with("probe-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::NotExecutable);
        assert_eq!(probe.path.as_deref(), Some(script.as_path()));
        assert!(!probe.available());

        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let probe = probe_binary_with("probe-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::Found);
        assert_eq!(probe.path.as_deref(), Some(script.as_path()));
        assert!(probe.available());
    }

    #[cfg(windows)]
    #[test]
    fn probe_applies_windows_launch_rules_without_running_anything() {
        let dir = tempfile::tempdir().unwrap();
        let path_os = OsString::from(dir.path());
        let marker = dir.path().join("ran");

        let exe = dir.path().join("direct-tool.exe");
        fs::write(&exe, b"not a real program").unwrap();
        let probe = probe_binary_with("direct-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::Found);
        assert_eq!(probe.path.as_deref(), Some(exe.as_path()));

        let real = dir.path().join("real-tool.exe");
        fs::write(&real, b"not a real program either").unwrap();
        let shim = dir.path().join("shim-tool.cmd");
        fs::write(&shim, "@\"%~dp0real-tool.exe\" %*\r\n").unwrap();
        let probe = probe_binary_with("shim-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::ForwardingShim);
        assert!(probe.available());
        assert_eq!(probe.path.as_deref(), Some(shim.as_path()));
        assert_eq!(
            probe
                .target
                .map(|target| target.to_string_lossy().to_ascii_lowercase()),
            Some(real.to_string_lossy().to_ascii_lowercase())
        );

        let batch = dir.path().join("batch-tool.cmd");
        fs::write(
            &batch,
            format!("@echo off\r\necho ran>\"{}\"\r\n", marker.display()),
        )
        .unwrap();
        let probe = probe_binary_with("batch-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::BatchWrapperRefused);
        assert!(!probe.available());

        let ps1 = dir.path().join("script-tool.ps1");
        fs::write(&ps1, "Write-Output ran\r\n").unwrap();
        let probe = probe_binary_with("script-tool", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::ScriptWrapperOnly);
        assert_eq!(probe.path.as_deref(), Some(ps1.as_path()));
        assert!(!probe.available());

        assert!(!marker.exists(), "the probe executed a candidate");
    }

    #[cfg(windows)]
    #[test]
    fn probe_cursor_vendor_launcher_reports_vendor_launcher_without_executing() {
        use std::path::PathBuf;
        use std::sync::OnceLock;

        const CURSOR_CMD: &str = concat!(
            "@echo off\r\n",
            "rem cursor-agent-promote-staged\r\n",
            "if exist \"%~dp0versions\\promote-staged.cmd\" call \"%~dp0versions\\promote-staged.cmd\"\r\n",
            "if errorlevel 1 exit /b 1\r\n",
            "@echo off\n",
            "setlocal enabledelayedexpansion\n",
            "set \"CURSOR_INVOKED_AS=%~nx0\"\n",
            "\n",
            "REM Get the directory of this script\n",
            "set \"SCRIPT_DIR=%~dp0\"\n",
            "REM Remove trailing backslash\n",
            "if \"%SCRIPT_DIR:~-1%\"==\"\\\" set \"SCRIPT_DIR=%SCRIPT_DIR:~0,-1%\"\n",
            "\n",
            "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SCRIPT_DIR%\\cursor-agent.ps1\" %*\n",
        );

        fn compiled_stub_exe() -> &'static Path {
            static STUB: OnceLock<PathBuf> = OnceLock::new();
            STUB.get_or_init(|| {
                let dir = std::env::temp_dir()
                    .join(format!("vyane-probe-cursor-stub-{}", std::process::id()));
                fs::create_dir_all(&dir).unwrap();
                let src = dir.join("stub.rs");
                fs::write(&src, "fn main() { std::process::exit(42); }\n").unwrap();
                let exe = dir.join("stub.exe");
                let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
                let status = std::process::Command::new(rustc)
                    .args(["--edition", "2021", "-o"])
                    .arg(&exe)
                    .arg(&src)
                    .status()
                    .unwrap();
                assert!(status.success(), "rustc failed to build probe stub.exe");
                exe
            })
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let marker = root.join("probe-executed");
        let cmd_path = root.join("cursor-agent.cmd");
        fs::write(&cmd_path, CURSOR_CMD).unwrap();
        fs::write(
            root.join("cursor-agent.ps1"),
            format!(
                "Set-Content -LiteralPath '{}' -Value ps1\r\n",
                marker.display()
            ),
        )
        .unwrap();

        let versions = root.join("versions");
        let old_ver = versions.join("2026.10.22-27dcf5f");
        let latest_ver = versions.join("2026.12.04-3564be9");
        fs::create_dir_all(&old_ver).unwrap();
        fs::create_dir_all(&latest_ver).unwrap();
        fs::write(
            versions.join("promote-staged.cmd"),
            format!("@echo promote>\"{}\"\r\n", marker.display()),
        )
        .unwrap();
        fs::copy(compiled_stub_exe(), old_ver.join("node.exe")).unwrap();
        fs::write(old_ver.join("index.js"), b"// old").unwrap();
        let expected_node = latest_ver.join("node.exe");
        fs::copy(compiled_stub_exe(), &expected_node).unwrap();
        fs::write(latest_ver.join("index.js"), b"// latest").unwrap();

        let path_os = OsString::from(root);
        let probe = probe_binary_with("cursor-agent", Some(&path_os));
        assert_eq!(probe.reason, BinaryProbeReason::VendorLauncher);
        assert_eq!(probe.reason.as_str(), "vendor_launcher");
        assert!(probe.available());
        assert_eq!(probe.path.as_deref(), Some(cmd_path.as_path()));
        assert_eq!(
            probe
                .target
                .as_ref()
                .map(|p| p.to_string_lossy().to_ascii_lowercase()),
            Some(expected_node.to_string_lossy().to_ascii_lowercase())
        );
        assert!(
            !marker.exists(),
            "probe must not execute launcher or node.exe"
        );

        // Modifying the `.cmd` template falls back safely to `batch_wrapper_refused`.
        fs::write(&cmd_path, format!("{CURSOR_CMD}echo extra\r\n")).unwrap();
        let refused = probe_binary_with("cursor-agent", Some(&path_os));
        assert_eq!(refused.reason, BinaryProbeReason::BatchWrapperRefused);
        assert!(!refused.available());
        assert!(!marker.exists());

        // Restore valid `.cmd` template: same-day timestamped builds resolve to the
        // unique latest `HH-MM-SS`, while an empty or tied `versions\` directory
        // falls back safely to `batch_wrapper_refused`.
        fs::write(&cmd_path, CURSOR_CMD).unwrap();
        let same_day_early = versions.join("2026.12.04-08-00-00-1111111");
        let same_day_late = versions.join("2026.12.04-19-30-15-3564BE9");
        fs::remove_dir_all(&latest_ver).unwrap();
        fs::create_dir_all(&same_day_early).unwrap();
        fs::create_dir_all(&same_day_late).unwrap();
        fs::copy(compiled_stub_exe(), same_day_early.join("node.exe")).unwrap();
        fs::write(same_day_early.join("index.js"), b"// early").unwrap();
        let late_node = same_day_late.join("node.exe");
        fs::copy(compiled_stub_exe(), &late_node).unwrap();
        fs::write(same_day_late.join("index.js"), b"// late").unwrap();

        let probe_same_day = probe_binary_with("cursor-agent", Some(&path_os));
        assert_eq!(probe_same_day.reason, BinaryProbeReason::VendorLauncher);
        assert_eq!(
            probe_same_day
                .target
                .as_ref()
                .map(|p| p.to_string_lossy().to_ascii_lowercase()),
            Some(late_node.to_string_lossy().to_ascii_lowercase())
        );

        fs::remove_dir_all(&old_ver).unwrap();
        fs::remove_dir_all(&same_day_early).unwrap();
        fs::remove_dir_all(&same_day_late).unwrap();
        let probe_no_valid = probe_binary_with("cursor-agent", Some(&path_os));
        assert_eq!(
            probe_no_valid.reason,
            BinaryProbeReason::BatchWrapperRefused
        );
        assert!(!probe_no_valid.available());
        assert!(!marker.exists());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn agy_probe_reports_unsupported_platform_off_linux() {
        let probe = probe_harness("agy").unwrap();
        assert_eq!(probe.reason, BinaryProbeReason::UnsupportedPlatform);
        assert!(!probe.available());
    }
}
