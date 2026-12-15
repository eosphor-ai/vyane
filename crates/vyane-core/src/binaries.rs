//! Executable lookup and safe batch-file launch helpers for POSIX and Windows.
//!
//! On POSIX each public helper is a straightforward native check:
//!
//! * [`is_executable_file`] checks that a path resolves to an existing regular
//!   file with an execute bit (`mode & 0o111 != 0`).
//! * [`resolve_executable_path`] returns the path unchanged when it is
//!   executable.
//! * [`which`] searches explicit paths directly and bare command names across
//!   `PATH`.
//! * [`launch_argv`] returns the argument vector untouched.
//!
//! Windows has no execute bit and no shebangs, and `CreateProcess` runs
//! `.bat`/`.cmd` wrappers through `cmd.exe`, which re-parses command lines
//! according to batch syntax (`&`, `|`, `%`, `^`, ... — the BatBadBut class of
//! command-injection vulnerabilities):
//!
//! * **Executable extensions.** Only `.com`, `.exe`, `.bat`, and `.cmd`
//!   (ordered and filtered by `PATHEXT`) count as launchable. Extensionless
//!   files and script-host extensions (`.js`, `.vbs`, `.ps1`) are never
//!   launchable.
//! * **Lookup.** [`which`] never returns an implicit current-directory hit on
//!   Windows; bare commands only match files under absolute `PATH` directories
//!   with launchable extensions, and appended suffixes are normalized to
//!   lowercase. Explicit paths with a separator resolve through
//!   [`resolve_executable_path`].
//! * **Forwarding batch shims.** [`cmd_shim_target`] unwraps pure forwarding
//!   shims (`"<program>" <fixed args> %*`, including npm/pnpm `dp0`/`%~dp0`/
//!   `%_prog%` and `IF EXIST ... ELSE` templates) up to 3 hops, refusing
//!   unknown variables, redirections, pipes, non-harmless `SET` assignments,
//!   cycles, or any target that is not a direct non-interpreter `.exe`/`.com`
//!   (checked by basename, canonicalized realpath, and on Windows a safe
//!   size + SHA-256 disguised-interpreter check against system and `PATH`
//!   interpreters).
//! * **Safe launch.** [`resolve_launch`] and [`launch_argv`] unwrap forwarding
//!   shims directly to the target executable. Multi-hop chains (`hops > 1`)
//!   additionally require every caller argument to consist of literal
//!   batch-safe characters with no fallback to `cmd.exe`. When generic shim
//!   unwrapping fails on `cursor-agent.cmd` or `agent.cmd`, [`resolve_launch`]
//!   uses a strict exact-line Cursor vendor-launcher matcher to resolve the
//!   bundled `node.exe` and `index.js` directly (plus `CURSOR_INVOKED_AS`)
//!   without `cmd.exe` or `powershell.exe`; generic [`launch_argv`] never
//!   returns a vendor-launcher plan because it cannot return the required
//!   environment injections. Other unwrappable batch files require both a
//!   batch-safe program path and batch-safe arguments, failing closed with
//!   [`UnsafeBatchLaunchError`] otherwise.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};

/// `true` when this build targets Windows.
pub const IS_WINDOWS: bool = cfg!(windows);

/// Extensions `CreateProcess` can launch, in the default order used when
/// `PATHEXT` is unset or contains no launchable entries.
const LAUNCHABLE_DEFAULT: &[&str] = &[".com", ".exe", ".bat", ".cmd"];

/// Batch-script extensions that `CreateProcess` dispatches through `cmd.exe`.
const BATCH_EXTENSIONS: &[&str] = &[".bat", ".cmd"];

/// Direct executable extensions that `CreateProcess` launches without a shell.
const DIRECT_EXECUTABLE_EXTENSIONS: &[&str] = &[".exe", ".com"];

/// Maximum shim size we will read and parse (64 KiB).
const SHIM_MAX_BYTES: usize = 64 * 1024;

/// Maximum number of batch-shim hops followed when unwrapping a chain.
const SHIM_MAX_DEPTH: usize = 3;

/// Variables a forwarding shim may `SET` without changing target semantics.
const SHIM_HARMLESS_SET: &[&str] = &["dp0", "_prog", "pathext"];

/// Programs that interpret, re-parse, or re-dispatch their command line and
/// must never be the final target of an unwrapped shim.
const INTERPRETER_PROGRAMS: &[&str] = &[
    "cmd",
    "command",
    "powershell",
    "powershell_ise",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "start",
    "forfiles",
    "msiexec",
    "regsvr32",
    "conhost",
    "explorer",
    "wt",
    "bash",
    "sh",
    "wsl",
];

/// `cmd.exe` internal commands: a bare command line such as `echo %*` invokes
/// the builtin rather than a same-named executable on `PATH`.
const CMD_BUILTINS: &[&str] = &[
    "assoc", "break", "call", "cd", "chdir", "cls", "color", "copy", "date", "del", "dir", "dpath",
    "echo", "endlocal", "erase", "exit", "for", "ftype", "goto", "if", "keys", "md", "mkdir",
    "mklink", "move", "path", "pause", "popd", "prompt", "pushd", "rd", "rem", "ren", "rename",
    "rmdir", "set", "setlocal", "shift", "start", "time", "title", "type", "ver", "verify", "vol",
];

/// Maximum byte length read from a Cursor `.cmd` launcher (4 KiB).
const CURSOR_LAUNCHER_MAX_BYTES: usize = 4 * 1024;

/// Top-level Windows Cursor CLI `.cmd` launcher (with `promote-staged`
/// preamble), after normalizing CRLF/LF and stripping blank and `REM`/`rem`
/// comment lines.
const CURSOR_TOP_LEVEL_TEMPLATE: &[&str] = &[
    "@echo off",
    r#"if exist "%~dp0versions\promote-staged.cmd" call "%~dp0versions\promote-staged.cmd""#,
    "if errorlevel 1 exit /b 1",
    "@echo off",
    "setlocal enabledelayedexpansion",
    r#"set "CURSOR_INVOKED_AS=%~nx0""#,
    r#"set "SCRIPT_DIR=%~dp0""#,
    r#"if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%""#,
    r#"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\cursor-agent.ps1" %*"#,
];

/// Version-directory Windows Cursor CLI `.cmd` launcher (`versions\<ver>\`),
/// after normalizing CRLF/LF and stripping blank and `REM`/`rem` comment lines.
const CURSOR_VERSION_DIR_TEMPLATE: &[&str] = &[
    "@echo off",
    "setlocal enabledelayedexpansion",
    r#"set "CURSOR_INVOKED_AS=%~nx0""#,
    r#"set "SCRIPT_DIR=%~dp0""#,
    r#"if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%""#,
    r#"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\cursor-agent.ps1" %*"#,
];

/// Default POSIX search path used when `PATH` is unset.
const POSIX_DEFAULT_PATH: &str = "/bin:/usr/bin";

/// How [`resolve_launch`] turned `argv[0]` into a concrete executable target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchKind {
    /// Direct executable (or POSIX passthrough / vetted literal-arg batch file).
    Direct,
    /// Pure forwarding `.bat`/`.cmd` shim unwrapped to a direct `.exe`/`.com`.
    ForwardingShim,
    /// Recognized vendor `.cmd` launcher unwrapped directly to its bundled
    /// runtime executable and fixed entrypoint script.
    VendorLauncher,
}

/// Concrete subprocess launch plan produced by [`resolve_launch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    /// Resolved executable path (or original `argv[0]` when unresolved).
    pub program: String,
    /// Arguments following `program`, with any fixed prefix arguments placed
    /// before the caller's arguments.
    pub args: Vec<String>,
    /// Additional environment variables required by a recognized vendor
    /// launcher (for example `CURSOR_INVOKED_AS=cursor-agent.cmd`), to be
    /// injected through [`crate::EnvPolicy`]. Empty for [`LaunchKind::Direct`]
    /// and [`LaunchKind::ForwardingShim`].
    pub env: Vec<(String, String)>,
    /// Classification of how `program` was resolved.
    pub kind: LaunchKind,
}

impl LaunchPlan {
    /// Flatten `[program, args...]` into a single argument vector.
    #[must_use]
    pub fn into_argv(self) -> Vec<String> {
        if self.program.is_empty() && self.args.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(1 + self.args.len());
        out.push(self.program);
        out.extend(self.args);
        out
    }
}

/// Error returned when a `.bat`/`.cmd` program cannot be started safely with
/// the supplied arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeBatchLaunchError {
    message: String,
}

impl UnsafeBatchLaunchError {
    /// Construct a new error carrying a diagnostic message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The human-readable reason the batch launch was refused.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for UnsafeBatchLaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UnsafeBatchLaunchError {}

impl From<UnsafeBatchLaunchError> for io::Error {
    fn from(err: UnsafeBatchLaunchError) -> Self {
        io::Error::other(err)
    }
}

impl From<io::Error> for UnsafeBatchLaunchError {
    fn from(err: io::Error) -> Self {
        Self::new(err.to_string())
    }
}

/// Whether `name` contains a path separator and therefore names a path rather
/// than a bare command name.
///
/// On POSIX this checks for `/`. On Windows this checks for `\` or `/`.
#[must_use]
pub fn has_path_separator(name: &str) -> bool {
    has_path_separator_on(name, IS_WINDOWS)
}

/// Whether `path` is an existing regular file this platform can execute.
///
/// On POSIX this checks that `path` is an existing file with an execute bit
/// (`mode & 0o111 != 0`). On Windows this checks that `path` is an existing
/// file whose extension is a launchable `PATHEXT` extension (`.com`, `.exe`,
/// `.bat`, or `.cmd`).
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    let pathext = env_pathext();
    let env = LookupEnv::host(None, pathext.as_deref());
    is_executable_file_with(path, &env)
}

/// Resolve an explicit program path, or `None` when it is not executable.
///
/// On POSIX this returns `Some(path.to_path_buf())` when `path` is executable.
/// On Windows this returns `path` when it already carries a launchable
/// extension and exists, otherwise the first existing `path + ext` across the
/// launchable `PATHEXT` extensions in order.
#[must_use]
pub fn resolve_executable_path(path: &Path) -> Option<PathBuf> {
    let pathext = env_pathext();
    let env = LookupEnv::host(None, pathext.as_deref());
    resolve_executable_path_with(path, &env)
}

/// Locate `cmd` on `path` (or the process `PATH` when `path` is `None`).
///
/// On POSIX this checks explicit paths directly and searches `PATH` for an
/// existing executable file. On Windows bare names are only searched under
/// absolute `PATH` directories with launchable extensions (`.com`, `.exe`,
/// `.bat`, `.cmd` in `PATHEXT` order) so an implicit current-directory hit or
/// a script-host file (`.js`, `.vbs`, `.ps1`) is never returned; appended
/// suffixes are normalized to lowercase.
#[must_use]
pub fn which(cmd: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    let pathext = env_pathext();
    let env_path = if path.is_none() {
        std::env::var_os("PATH")
    } else {
        None
    };
    let effective_path = path.or(env_path.as_deref());
    let env = LookupEnv::host(effective_path, pathext.as_deref());
    which_with(cmd, &env)
}

/// Return `[program, fixed_args...]` for a forwarding `.bat`/`.cmd` shim, or
/// `None` if `path` is not a pure forwarding shim to a direct non-interpreter
/// `.exe`/`.com`.
///
/// Shims may chain through up to 3 batch files. Unknown variables,
/// redirections, pipes, non-harmless `SET` statements, multiple commands
/// without `IF ... ELSE`, cycles, scripts, and interpreters (including
/// canonicalized aliases and, on Windows, byte-copied disguised interpreters)
/// all return `None`.
#[must_use]
pub fn cmd_shim_target(path: &Path) -> Option<Vec<String>> {
    let pathext = env_pathext();
    let env_path = std::env::var_os("PATH");
    let env = LookupEnv::host(env_path.as_deref(), pathext.as_deref());
    cmd_shim_target_with(path, &env, None)
}

/// Resolve `argv` into a concrete [`LaunchPlan`] (executable, fixed prefix
/// arguments + caller arguments, and any required vendor-launcher environment
/// injections) using the process `PATH`.
pub fn resolve_launch(argv: &[String]) -> Result<LaunchPlan, UnsafeBatchLaunchError> {
    let env_path = std::env::var_os("PATH");
    resolve_launch_with_path(argv, env_path.as_deref())
}

/// Resolve `argv` into a concrete [`LaunchPlan`] using `path` (or the process
/// `PATH` when `path` is `None`), allowing recognized vendor `.cmd` launchers.
///
/// See [`resolve_launch_with_options`] for the step-by-step resolution rules
/// and to disable vendor-launcher unwrapping for callers that do not inject
/// companion environment variables.
pub fn resolve_launch_with_path(
    argv: &[String],
    path: Option<&OsStr>,
) -> Result<LaunchPlan, UnsafeBatchLaunchError> {
    resolve_launch_with_options(argv, path, true)
}

/// Resolve `argv` into a concrete [`LaunchPlan`] using `path` (or the process
/// `PATH` when `path` is `None`), unwrapping recognized vendor `.cmd` launchers
/// only when `allow_vendor_launcher` is `true`.
///
/// On POSIX this returns `argv` untouched with [`LaunchKind::Direct`] and an
/// empty `env`. On Windows:
///
/// 1. `argv[0]` is resolved via [`which`] (bare names) or
///    [`resolve_executable_path`] (paths with separators).
/// 2. Non-batch targets return [`LaunchKind::Direct`].
/// 3. Pure forwarding `.bat`/`.cmd` shims unwrap to [`LaunchKind::ForwardingShim`].
/// 4. When `allow_vendor_launcher` is `true`, generic shim unwrapping fails,
///    and the resolved batch filename is `cursor-agent.cmd` or `agent.cmd`, the
///    strict Cursor vendor-launcher recognizer checks the exact `.cmd` template
///    and directory layout and returns [`LaunchKind::VendorLauncher`]
///    (`node.exe` + `[<index.js>, ...]` + `CURSOR_INVOKED_AS`).
/// 5. Any other unwrappable batch file (including vendor `.cmd` launchers when
///    `allow_vendor_launcher` is `false`) requires both a batch-safe program
///    path and batch-safe arguments, failing closed with
///    [`UnsafeBatchLaunchError`].
pub fn resolve_launch_with_options(
    argv: &[String],
    path: Option<&OsStr>,
    allow_vendor_launcher: bool,
) -> Result<LaunchPlan, UnsafeBatchLaunchError> {
    if argv.is_empty() {
        return Ok(LaunchPlan {
            program: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            kind: LaunchKind::Direct,
        });
    }
    if !IS_WINDOWS {
        return Ok(LaunchPlan {
            program: argv[0].clone(),
            args: argv[1..].to_vec(),
            env: Vec::new(),
            kind: LaunchKind::Direct,
        });
    }
    let pathext = env_pathext();
    let env_path = if path.is_none() {
        std::env::var_os("PATH")
    } else {
        None
    };
    let effective_path = path.or(env_path.as_deref());
    let env = LookupEnv::host(effective_path, pathext.as_deref());
    resolve_launch_inner(argv, &env, None, allow_vendor_launcher)
}

/// Prepare `argv` for subprocess execution without exposing batch files to
/// `cmd.exe` command injection.
///
/// Unlike [`resolve_launch`], this generic helper never returns a
/// [`LaunchKind::VendorLauncher`] plan (which requires companion environment
/// injections such as `CURSOR_INVOKED_AS`); recognized vendor `.cmd` launchers
/// keep the pre-vendor behavior and are treated like any other unwrappable
/// batch file here.
///
/// On POSIX this returns `Ok(argv.to_vec())` unchanged. On Windows:
///
/// 1. `argv[0]` is resolved via [`which`] (bare names) or
///    [`resolve_executable_path`] (paths with separators).
/// 2. Non-batch targets are returned directly.
/// 3. Forwarding `.bat`/`.cmd` shims are unwrapped to their direct `.exe`/`.com`
///    target plus fixed arguments. Multi-hop chains (`hops > 1`) require every
///    caller argument to be batch-safe, failing closed with
///    [`UnsafeBatchLaunchError`] with no fallback to `cmd.exe`.
/// 4. Unwrappable batch files (including vendor `.cmd` launchers) require both
///    a batch-safe program path and batch-safe arguments, otherwise returning
///    [`UnsafeBatchLaunchError`].
pub fn launch_argv(argv: &[String]) -> Result<Vec<String>, UnsafeBatchLaunchError> {
    if !IS_WINDOWS || argv.is_empty() {
        return Ok(argv.to_vec());
    }
    resolve_launch_with_options(argv, None, false).map(LaunchPlan::into_argv)
}

// ── Cross-platform testable core ─────────────────────────────────────────────

/// Explicit platform and lookup environment used by internal helpers and tests
/// so both POSIX and Windows rules are exercised on every CI platform.
#[derive(Debug, Clone)]
pub(crate) struct LookupEnv<'a> {
    pub(crate) on_windows: bool,
    pub(crate) path: Option<&'a OsStr>,
    pub(crate) pathext: Option<&'a str>,
    pub(crate) check_disguised_interpreters: bool,
}

impl<'a> LookupEnv<'a> {
    fn host(path: Option<&'a OsStr>, pathext: Option<&'a str>) -> Self {
        Self {
            on_windows: IS_WINDOWS,
            path,
            pathext,
            check_disguised_interpreters: IS_WINDOWS,
        }
    }
}

pub(crate) fn has_path_separator_on(name: &str, on_windows: bool) -> bool {
    if on_windows {
        name.contains('\\') || name.contains('/')
    } else {
        name.contains('/')
    }
}

fn env_pathext() -> Option<String> {
    std::env::var("PATHEXT").ok()
}

pub(crate) fn launchable_extensions_from(pathext: Option<&str>) -> Vec<&'static str> {
    let mut ordered = Vec::new();
    if let Some(raw) = pathext {
        for item in raw.split(';') {
            let ext = item.trim().to_ascii_lowercase();
            if let Some(&canonical) = LAUNCHABLE_DEFAULT.iter().find(|&&d| d == ext)
                && !ordered.contains(&canonical)
            {
                ordered.push(canonical);
            }
        }
    }
    if ordered.is_empty() {
        LAUNCHABLE_DEFAULT.to_vec()
    } else {
        ordered
    }
}

/// Split a path string into `(stem, ext)` for the basename component, matching
/// Python's `os.path.splitext(os.path.basename(path))` semantics: leading dots
/// on a basename (`.exe`, `..cmd`) are not treated as an extension.
fn basename_stem_and_ext_lower(path: &str, on_windows: bool) -> (String, Option<String>) {
    let basename = if on_windows {
        path.rsplit(['\\', '/']).next().unwrap_or(path)
    } else {
        path.rsplit('/').next().unwrap_or(path)
    };
    let non_dot_idx = basename.find(|c| c != '.');
    let Some(start) = non_dot_idx else {
        return (basename.to_ascii_lowercase(), None);
    };
    let tail = &basename[start..];
    match tail.rfind('.') {
        Some(rel_dot) => {
            let dot_idx = start + rel_dot;
            let stem = basename[..dot_idx].to_ascii_lowercase();
            let ext = basename[dot_idx..].to_ascii_lowercase();
            (stem, Some(ext))
        }
        None => (basename.to_ascii_lowercase(), None),
    }
}

fn path_ext_lower(path: &str, on_windows: bool) -> Option<String> {
    basename_stem_and_ext_lower(path, on_windows).1
}

fn is_batch_file(path: &str, on_windows: bool) -> bool {
    path_ext_lower(path, on_windows)
        .as_deref()
        .is_some_and(|ext| BATCH_EXTENSIONS.contains(&ext))
}

fn windows_candidates(path: &str, pathext: Option<&str>) -> Vec<String> {
    let exts = launchable_extensions_from(pathext);
    if path_ext_lower(path, true)
        .as_deref()
        .is_some_and(|ext| exts.contains(&ext))
    {
        return vec![path.to_owned()];
    }
    exts.into_iter().map(|ext| format!("{path}{ext}")).collect()
}

pub(crate) fn is_executable_file_with(path: &Path, env: &LookupEnv<'_>) -> bool {
    if path.as_os_str().is_empty() {
        return false;
    }
    if !env.on_windows {
        return is_posix_executable_file(path);
    }
    let path_str = path.to_string_lossy();
    let exts = launchable_extensions_from(env.pathext);
    let has_launchable_ext = path_ext_lower(&path_str, true)
        .as_deref()
        .is_some_and(|ext| exts.contains(&ext));
    has_launchable_ext && path.is_file()
}

#[cfg(unix)]
fn is_posix_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn is_posix_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

pub(crate) fn resolve_executable_path_with(path: &Path, env: &LookupEnv<'_>) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if !env.on_windows {
        return is_executable_file_with(path, env).then(|| path.to_path_buf());
    }
    let path_str = path.to_string_lossy();
    for candidate in windows_candidates(&path_str, env.pathext) {
        let candidate_path = PathBuf::from(&candidate);
        if candidate_path.is_file() {
            return Some(candidate_path);
        }
    }
    None
}

/// Whether `dir` is an absolute Windows directory path (drive-anchored such as
/// `C:\foo` or `C:/foo`, UNC `\\host\share`, or root-anchored `\foo` / `/foo`).
/// Relative entries like `.`, `bin`, or drive-relative `C:foo` return `false`.
fn is_windows_abs_dir(dir: &str) -> bool {
    let bytes = dir.as_bytes();
    let rest = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &dir[2..]
    } else {
        dir
    };
    rest.starts_with('\\') || rest.starts_with('/')
}

pub(crate) fn which_with(cmd: &str, env: &LookupEnv<'_>) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    if has_path_separator_on(cmd, env.on_windows) {
        return resolve_executable_path_with(Path::new(cmd), env);
    }
    if !env.on_windows {
        let default_os = OsString::from(POSIX_DEFAULT_PATH);
        let search = env.path.unwrap_or(default_os.as_os_str());
        for dir in split_posix_path(search) {
            let candidate = if dir.as_os_str().is_empty() {
                PathBuf::from(cmd)
            } else {
                dir.join(cmd)
            };
            if is_executable_file_with(&candidate, env) {
                return Some(candidate);
            }
        }
        return None;
    }

    let search = env.path?;
    let search_str = search.to_string_lossy();
    let candidates = windows_candidates(cmd, env.pathext);
    for raw_dir in search_str.split(';') {
        let dir = raw_dir.trim().trim_matches('"');
        if dir.is_empty() || !is_windows_abs_dir(dir) {
            continue;
        }
        let dir_path = Path::new(dir);
        for name in &candidates {
            let candidate = dir_path.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn split_posix_path(path: &OsStr) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        std::env::split_paths(path).collect()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy()
            .split(':')
            .map(PathBuf::from)
            .collect()
    }
}

// ── Character safety rules (BatBadBut) ───────────────────────────────────────

/// Characters `cmd.exe` passes through literally in a batch command line:
/// Unicode alphanumeric, `_`, `-`, `+`, `.`, `/`, `\`, `:`, `@`, `#`, `~`,
/// `[`, `]`, `{`, `}`, `'`, space, and tab.
fn is_batch_safe_arg_char(ch: char) -> bool {
    ch.is_alphanumeric()
        || matches!(
            ch,
            '_' | '-'
                | '+'
                | '.'
                | '/'
                | '\\'
                | ':'
                | '@'
                | '#'
                | '~'
                | '['
                | ']'
                | '{'
                | '}'
                | '\''
                | ' '
                | '\t'
        )
}

pub(crate) fn is_batch_safe_argument(arg: &str) -> bool {
    arg.chars().all(is_batch_safe_arg_char)
}

/// Program paths may additionally contain `(` and `)` (for example
/// `Program Files (x86)`).
pub(crate) fn is_batch_safe_program(program: &str) -> bool {
    program
        .chars()
        .all(|ch| is_batch_safe_arg_char(ch) || ch == '(' || ch == ')')
}

// ── Batch shim parsing ───────────────────────────────────────────────────────

fn read_shim(path: &Path) -> Option<Vec<String>> {
    let file = File::open(path).ok()?;
    let mut data = Vec::new();
    file.take((SHIM_MAX_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() > SHIM_MAX_BYTES || data.contains(&0) {
        return None;
    }
    let text = String::from_utf8(data).ok()?;
    Some(split_shim_lines(&text))
}

/// Split lines on `\r\n`, `\n`, or lone `\r` and trim each line, matching
/// Python's `[line.strip() for line in text.splitlines()]`.
fn split_shim_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(text[start..i].trim().to_owned());
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(text[start..i].trim().to_owned());
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(text[start..].trim().to_owned());
    }
    lines
}

/// Strip an ASCII case-insensitive prefix without slicing inside a multi-byte
/// UTF-8 character.
fn strip_ascii_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if !prefix.is_ascii() {
        return None;
    }
    let head = s.as_bytes().get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix.as_bytes()) {
        return None;
    }
    // `head` matched pure ASCII bytes, so `prefix.len()` is guaranteed to be a
    // UTF-8 character boundary.
    Some(&s[prefix.len()..])
}

/// Strip a case-insensitive ASCII keyword followed by at least one whitespace
/// character.
fn strip_keyword_ws<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = strip_ascii_prefix_ignore_case(s, kw)?;
    let first = rest.chars().next()?;
    if !first.is_whitespace() {
        return None;
    }
    Some(rest.trim_start())
}

fn is_shim_else_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix(')') else {
        return false;
    };
    let Some(after) = strip_ascii_prefix_ignore_case(rest.trim_start(), "else") else {
        return false;
    };
    match after.chars().next() {
        None => true,
        Some(ch) => !(ch.is_alphanumeric() || ch == '_'),
    }
}

/// Match statements that only steer control flow inside a forwarding shim.
fn is_shim_noise(line: &str) -> bool {
    // Exact keywords and simple prefixes.
    if line.eq_ignore_ascii_case("setlocal")
        || line.eq_ignore_ascii_case("endlocal")
        || line == ")"
        || line.starts_with("::")
    {
        return true;
    }

    // `rem` or `rem <anything>`
    if line.eq_ignore_ascii_case("rem") || strip_keyword_ws(line, "rem").is_some() {
        return true;
    }

    // `:<label>` (single non-whitespace token)
    if let Some(label) = line.strip_prefix(':')
        && !label.is_empty()
        && !label.chars().any(char::is_whitespace)
    {
        return true;
    }

    // `echo off`
    if let Some(rest) = strip_keyword_ws(line, "echo")
        && rest.eq_ignore_ascii_case("off")
    {
        return true;
    }

    // `goto <label>`
    if let Some(rest) = strip_keyword_ws(line, "goto")
        && !rest.is_empty()
        && !rest.chars().any(char::is_whitespace)
    {
        return true;
    }

    // `exit /b` or `exit /b <digits>`
    if let Some(rest) = strip_keyword_ws(line, "exit") {
        if rest.eq_ignore_ascii_case("/b") {
            return true;
        }
        if let Some(code) = strip_keyword_ws(rest, "/b")
            && !code.is_empty()
            && code.chars().all(|c| c.is_ascii_digit())
        {
            return true;
        }
    }

    // `call :<label>`
    if let Some(rest) = strip_keyword_ws(line, "call")
        && let Some(label) = rest.strip_prefix(':')
        && !label.is_empty()
        && !label.chars().any(char::is_whitespace)
    {
        return true;
    }

    // `) else (`
    if let Some(rest) = line.strip_prefix(')')
        && let Some(after) = strip_ascii_prefix_ignore_case(rest.trim_start(), "else")
        && after.trim_start() == "("
    {
        return true;
    }

    // `if [not] exist "<path>" (`
    if let Some(after_if) = strip_keyword_ws(line, "if") {
        let after_opt_not = strip_keyword_ws(after_if, "not").unwrap_or(after_if);
        if let Some(after_exist) = strip_keyword_ws(after_opt_not, "exist")
            && let Some(before_paren) = after_exist.strip_suffix('(')
        {
            let quoted = before_paren.trim_end();
            if let Some(inner) = quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                && !inner.contains('"')
            {
                return true;
            }
        }

        // `if not defined <var> (`
        if let Some(after_not) = strip_keyword_ws(after_if, "not")
            && let Some(after_defined) = strip_keyword_ws(after_not, "defined")
            && let Some(before_paren) = after_defined.strip_suffix('(')
        {
            let var = before_paren.trim_end();
            if !var.is_empty() && !var.chars().any(char::is_whitespace) {
                return true;
            }
        }
    }

    false
}

/// Parse `set [/<flag>] ["]<name>=<value>["]`.
fn parse_set_line(line: &str) -> Option<(String, String)> {
    let mut rest = strip_keyword_ws(line, "set")?;
    // Optional `/<ascii-letter>` switch followed by whitespace.
    let bytes = rest.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() {
        let after_flag = &rest[2..];
        if after_flag.chars().next().is_some_and(char::is_whitespace) {
            rest = after_flag.trim_start();
        }
    }
    let rest = rest.trim_end();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let (lhs, rhs) = rest.split_once('=')?;
    let name = lhs.trim_end();
    if name.is_empty() || name.contains(['=', '"', ' ']) {
        return None;
    }
    let value = rhs.strip_suffix('"').unwrap_or(rhs);
    Some((name.to_owned(), value.to_owned()))
}

#[derive(Debug, Clone, Copy)]
enum ShimToken<'a> {
    Quoted(&'a str),
    Bare(&'a str),
}

/// Tokenize a shim command body equivalently to `re.compile(r'"([^"]*)"|(\S+)')`.
fn tokenize_shim_body(body: &str) -> Vec<ShimToken<'_>> {
    let mut tokens = Vec::new();
    let mut idx = 0;
    let len = body.len();
    while idx < len {
        let rest = &body[idx..];
        let trimmed_len = rest.len() - rest.trim_start().len();
        idx += trimmed_len;
        if idx >= len {
            break;
        }
        let current = &body[idx..];
        if let Some(after_open) = current.strip_prefix('"')
            && let Some(close_rel) = after_open.find('"')
        {
            tokens.push(ShimToken::Quoted(&after_open[..close_rel]));
            idx += 1 + close_rel + 1;
            continue;
        }
        let end_rel = current.find(char::is_whitespace).unwrap_or(current.len());
        tokens.push(ShimToken::Bare(&current[..end_rel]));
        idx += end_rel;
    }
    tokens
}

/// Expand `%~dp0` and `%dp0%` inside a shim token, failing on any other
/// `%NAME%` variable reference.
fn expand_shim_token(token: &str, shim_dir: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(token.len());
    let bytes = token.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let after = &token[i + 1..];
            if let Some(rem) = after.strip_prefix("~dp0") {
                out.push_str(shim_dir);
                i += 1 + 4;
                if rem.starts_with('%') {
                    i += 1;
                }
                continue;
            }
            if after
                .as_bytes()
                .first()
                .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
            {
                let mut end = 1;
                let after_bytes = after.as_bytes();
                while end < after_bytes.len()
                    && (after_bytes[end].is_ascii_alphanumeric() || after_bytes[end] == b'_')
                {
                    end += 1;
                }
                let name = &after[..end];
                if name == "dp0" {
                    out.push_str(shim_dir);
                    i += 1 + end;
                    if after_bytes.get(end) == Some(&b'%') {
                        i += 1;
                    }
                    continue;
                }
                return Err(());
            }
        }
        if let Some(ch) = token[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if out.contains(shim_dir) {
        Ok(normpath_expanded(&out))
    } else {
        Ok(out)
    }
}

/// Lexically normalize an expanded shim path (collapsing `\\` / `//`, `.`, and
/// `..`) while preserving the host filesystem separator so resolved paths remain
/// valid on both Windows and POSIX hosts running Windows-mode unit tests.
fn normpath_expanded(path: &str) -> String {
    let use_backslash = cfg!(windows) || is_windows_drive_or_unc(path);
    let sep = if use_backslash { '\\' } else { '/' };

    let (prefix, rest) = split_normpath_prefix(path, use_backslash);
    let mut comps: Vec<&str> = Vec::new();
    let is_rooted = !prefix.is_empty();

    for part in rest.split(['\\', '/']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if let Some(&last) = comps.last()
                && last != ".."
            {
                comps.pop();
            } else if !is_rooted {
                comps.push("..");
            }
        } else {
            comps.push(part);
        }
    }

    let mut out = prefix;
    for (idx, comp) in comps.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.push_str(comp);
    }
    if out.is_empty() { ".".to_owned() } else { out }
}

fn is_windows_drive_or_unc(path: &str) -> bool {
    let b = path.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') || path.starts_with(r"\\")
}

fn split_normpath_prefix(path: &str, use_backslash: bool) -> (String, &str) {
    let b = path.as_bytes();
    if use_backslash {
        // Extended-length UNC (`\\?\UNC\server\share\`) or drive (`\\?\C:\`).
        if let Some(after_ext_unc) = path.strip_prefix(r"\\?\UNC\") {
            let mut parts = after_ext_unc.splitn(3, ['\\', '/']);
            if let (Some(server), Some(share)) = (parts.next(), parts.next())
                && !server.is_empty()
                && !share.is_empty()
            {
                let rest = parts.next().unwrap_or("");
                return (format!(r"\\?\UNC\{server}\{share}\"), rest);
            }
            return (r"\\?\UNC\".to_owned(), after_ext_unc);
        }
        if let Some(after_ext) = path.strip_prefix(r"\\?\") {
            let eb = after_ext.as_bytes();
            if eb.len() >= 2 && eb[0].is_ascii_alphabetic() && eb[1] == b':' {
                let after_drive = &after_ext[2..];
                if let Some(rest) = after_drive.strip_prefix(['\\', '/']) {
                    return (format!(r"\\?\{}\", &after_ext[..2]), rest);
                }
                return (format!(r"\\?\{}", &after_ext[..2]), after_drive);
            }
            return (r"\\?\".to_owned(), after_ext);
        }
        if let Some(after_unc) = path.strip_prefix(r"\\") {
            let mut parts = after_unc.splitn(3, ['\\', '/']);
            if let (Some(server), Some(share)) = (parts.next(), parts.next())
                && !server.is_empty()
                && !share.is_empty()
            {
                let rest = parts.next().unwrap_or("");
                return (format!(r"\\{server}\{share}\"), rest);
            }
            return (r"\\".to_owned(), after_unc);
        }
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let after_drive = &path[2..];
            if let Some(rest) = after_drive.strip_prefix(['\\', '/']) {
                return (format!("{}\\", &path[..2]), rest);
            }
            return (path[..2].to_owned(), after_drive);
        }
        if let Some(rest) = path.strip_prefix(['\\', '/']) {
            return ("\\".to_owned(), rest);
        }
        (String::new(), path)
    } else if let Some(rest) = path.strip_prefix('/') {
        ("/".to_owned(), rest)
    } else {
        (String::new(), path)
    }
}

// ── Interpreter blocklist & disguised-interpreter digest check ───────────────

fn program_names(path: &Path, on_windows: bool) -> HashSet<String> {
    let mut names = HashSet::new();
    let raw = path.to_string_lossy();
    names.insert(basename_stem_and_ext_lower(&raw, on_windows).0);
    if let Ok(real) = std::fs::canonicalize(path) {
        let real_str = real.to_string_lossy();
        names.insert(basename_stem_and_ext_lower(&real_str, on_windows).0);
    }
    names
}

fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Lazy size-indexed SHA-256 catalog of known interpreter binaries.
#[derive(Debug, Default)]
pub(crate) struct InterpreterCatalog {
    paths_by_size: HashMap<u64, Vec<PathBuf>>,
    digests_by_size: HashMap<u64, HashSet<[u8; 32]>>,
}

impl InterpreterCatalog {
    pub(crate) fn from_paths(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut paths_by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
        let mut seen = HashSet::new();
        for item in paths {
            if !seen.insert(item.clone()) {
                continue;
            }
            if let Ok(meta) = std::fs::metadata(&item)
                && meta.is_file()
            {
                paths_by_size.entry(meta.len()).or_default().push(item);
            }
        }
        Self {
            paths_by_size,
            digests_by_size: HashMap::new(),
        }
    }

    fn discover_host_windows() -> Self {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let roots = [
            Path::new(&system_root).join("System32"),
            Path::new(&system_root).join("SysWOW64"),
            Path::new(&system_root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0"),
        ];
        let mut found = Vec::new();
        let pathext = env_pathext();
        let env_path = std::env::var_os("PATH");
        let lookup_env = LookupEnv::host(env_path.as_deref(), pathext.as_deref());
        for name in INTERPRETER_PROGRAMS {
            for ext in DIRECT_EXECUTABLE_EXTENSIONS {
                for root in &roots {
                    let candidate = root.join(format!("{name}{ext}"));
                    if candidate.is_file() {
                        found.push(candidate);
                    }
                }
            }
            if let Some(located) = which_with(name, &lookup_env) {
                let located_str = located.to_string_lossy();
                if path_ext_lower(&located_str, true)
                    .as_deref()
                    .is_some_and(|ext| DIRECT_EXECUTABLE_EXTENSIONS.contains(&ext))
                {
                    found.push(located);
                }
            }
        }
        Self::from_paths(found)
    }

    fn matches_disguised(&mut self, path: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return true;
        };
        let size = meta.len();
        if !self.digests_by_size.contains_key(&size) {
            let Some(items) = self.paths_by_size.remove(&size) else {
                return false;
            };
            let mut bucket = HashSet::new();
            for item in items {
                if let Ok(digest) = sha256_file(&item) {
                    bucket.insert(digest);
                }
            }
            if bucket.is_empty() {
                return false;
            }
            self.digests_by_size.insert(size, bucket);
        }
        let Some(known) = self.digests_by_size.get(&size) else {
            return false;
        };
        match sha256_file(path) {
            Ok(digest) => known.contains(&digest),
            Err(_) => true,
        }
    }
}

static HOST_INTERPRETERS: OnceLock<Mutex<InterpreterCatalog>> = OnceLock::new();

fn is_disguised_interpreter(
    path: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> bool {
    if let Some(catalog) = override_catalog {
        let mut guard = catalog.lock().unwrap_or_else(|e| e.into_inner());
        return guard.matches_disguised(path);
    }
    if !env.check_disguised_interpreters || !IS_WINDOWS {
        return false;
    }
    let catalog =
        HOST_INTERPRETERS.get_or_init(|| Mutex::new(InterpreterCatalog::discover_host_windows()));
    let mut guard = catalog.lock().unwrap_or_else(|e| e.into_inner());
    guard.matches_disguised(path)
}

pub(crate) fn is_direct_executable_with(
    path: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> bool {
    let path_str = path.to_string_lossy();
    let is_direct_ext = path_ext_lower(&path_str, env.on_windows)
        .as_deref()
        .is_some_and(|ext| DIRECT_EXECUTABLE_EXTENSIONS.contains(&ext));
    if !is_direct_ext {
        return false;
    }
    let names = program_names(path, env.on_windows);
    if names
        .iter()
        .any(|name| INTERPRETER_PROGRAMS.contains(&name.as_str()))
    {
        return false;
    }
    if !path.is_file() {
        return false;
    }
    !is_disguised_interpreter(path, env, override_catalog)
}

fn resolve_shim_program(token: &str, env: &LookupEnv<'_>) -> Option<String> {
    if has_path_separator_on(token, env.on_windows) {
        let p = Path::new(token);
        return is_executable_file_with(p, env).then(|| token.to_owned());
    }
    if CMD_BUILTINS.contains(&token.to_ascii_lowercase().as_str()) {
        return None;
    }
    which_with(token, env).map(|p| p.to_string_lossy().into_owned())
}

fn shim_forward(shim: &Path, env: &LookupEnv<'_>) -> Option<Vec<String>> {
    let lines = read_shim(shim)?;
    let abs_shim = std::path::absolute(shim).ok()?;
    let parent = abs_shim.parent()?;
    let mut shim_dir = parent.to_string_lossy().into_owned();
    let sep = std::path::MAIN_SEPARATOR;
    if !shim_dir.ends_with(sep) {
        shim_dir.push(sep);
    }

    let mut variables: HashMap<String, String> = HashMap::new();
    let mut candidates: Vec<Vec<String>> = Vec::new();
    let mut has_else = false;

    for raw in lines {
        let line = raw.trim_start_matches('@').trim();
        if line.is_empty() || is_shim_noise(line) {
            has_else = has_else || is_shim_else_line(line);
            continue;
        }
        if let Some((name, value)) = parse_set_line(line) {
            let lower = name.to_ascii_lowercase();
            if !SHIM_HARMLESS_SET.contains(&lower.as_str()) {
                return None;
            }
            if lower == "_prog" {
                variables.insert(
                    "_prog".to_owned(),
                    value.trim().trim_matches('"').to_owned(),
                );
            }
            continue;
        }
        if !line.ends_with("%*") {
            return None;
        }
        // npm: `endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%" ... %*`
        let command = if line.contains("\"%_prog%\"") {
            line.rsplit_once(" & ").map_or(line, |(_, rhs)| rhs)
        } else {
            line
        };
        let body = command.strip_suffix("%*")?.trim_end();
        let mut tokens = Vec::new();
        for tok in tokenize_shim_body(body) {
            let raw_tok = match tok {
                ShimToken::Quoted(q) => q,
                ShimToken::Bare(b) => {
                    if !is_batch_safe_argument(b) {
                        return None;
                    }
                    b
                }
            };
            match expand_shim_token(raw_tok, &shim_dir) {
                Ok(expanded) => tokens.push(expanded),
                Err(()) => {
                    if raw_tok.trim_matches('"') != "%_prog%" {
                        return None;
                    }
                    tokens.push("%_prog%".to_owned());
                }
            }
        }
        if tokens.is_empty()
            || tokens
                .iter()
                .filter(|t| t.as_str() != "%_prog%")
                .any(|t| t.contains('%'))
        {
            return None;
        }
        candidates.push(tokens);
    }

    if candidates.is_empty() || (candidates.len() > 1 && !has_else) {
        return None;
    }

    for tokens in candidates {
        let program_token = &tokens[0];
        let options: Vec<String> = if program_token == "%_prog%" {
            vec![
                parent.join("node.exe").to_string_lossy().into_owned(),
                variables.get("_prog").cloned().unwrap_or_default(),
            ]
        } else {
            vec![program_token.clone()]
        };
        for option in options {
            if option.is_empty() || option.contains('%') {
                continue;
            }
            if let Some(program) = resolve_shim_program(&option, env) {
                let mut out = Vec::with_capacity(tokens.len());
                out.push(program);
                out.extend_from_slice(&tokens[1..]);
                return Some(out);
            }
        }
    }

    None
}

fn cycle_key(path: &Path, on_windows: bool) -> String {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let text = abs.to_string_lossy();
    let normalized = normpath_expanded(&text);
    if on_windows {
        normalized.replace('/', "\\").to_ascii_lowercase()
    } else {
        normalized
    }
}

fn unwrap_shim_chain_with(
    path: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> Option<(Vec<String>, usize)> {
    let mut current = path.to_string_lossy().into_owned();
    let mut fixed: Vec<String> = Vec::new();
    let mut hops: usize = 0;
    let mut seen: HashSet<String> = HashSet::new();

    while is_batch_file(&current, env.on_windows) {
        hops += 1;
        let key = cycle_key(Path::new(&current), env.on_windows);
        if hops > SHIM_MAX_DEPTH || !seen.insert(key) {
            return None;
        }
        let forward = shim_forward(Path::new(&current), env)?;
        let mut iter = forward.into_iter();
        current = iter.next()?;
        let mut next_fixed: Vec<String> = iter.collect();
        next_fixed.extend(fixed);
        fixed = next_fixed;
    }

    if hops == 0 || !is_direct_executable_with(Path::new(&current), env, override_catalog) {
        return None;
    }

    let mut target = Vec::with_capacity(1 + fixed.len());
    target.push(current);
    target.extend(fixed);
    Some((target, hops))
}

pub(crate) fn cmd_shim_target_with(
    path: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> Option<Vec<String>> {
    unwrap_shim_chain_with(path, env, override_catalog).map(|(target, _)| target)
}

fn require_batch_safe_arguments(
    program: &str,
    arguments: &[String],
) -> Result<(), UnsafeBatchLaunchError> {
    let unsafe_count = arguments
        .iter()
        .filter(|arg| !is_batch_safe_argument(arg))
        .count();
    if unsafe_count > 0 {
        return Err(UnsafeBatchLaunchError::new(format!(
            "refusing to run batch file {program:?} on Windows: {unsafe_count} \
             argument(s) contain characters cmd.exe would interpret (such as \
             % ^ & | < > \" or newlines). Point the setting at the real \
             executable (.exe) or its script instead of the .cmd/.bat wrapper."
        )));
    }
    Ok(())
}

// ── Cursor CLI vendor launcher (Windows) ─────────────────────────────────────

/// Canonical `CURSOR_INVOKED_AS` value (`%~nx0`) when `path`'s basename is
/// `cursor-agent.cmd` or `agent.cmd`. Any other filename returns `None`.
fn cursor_launcher_invoked_as(path: &Path, on_windows: bool) -> Option<&'static str> {
    let raw = path.to_string_lossy();
    let basename = if on_windows {
        raw.rsplit(['\\', '/']).next().unwrap_or(&raw)
    } else {
        raw.rsplit('/').next().unwrap_or(&raw)
    };
    if basename.eq_ignore_ascii_case("cursor-agent.cmd") {
        Some("cursor-agent.cmd")
    } else if basename.eq_ignore_ascii_case("agent.cmd") {
        Some("agent.cmd")
    } else {
        None
    }
}

fn is_cursor_rem_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    if trimmed.eq_ignore_ascii_case("rem") {
        return true;
    }
    strip_ascii_prefix_ignore_case(trimmed, "rem")
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch == ' ' || ch == '\t')
}

/// Verify that `bytes` (at most [`CURSOR_LAUNCHER_MAX_BYTES`]) normalizes to an
/// exact line-by-line match of [`CURSOR_TOP_LEVEL_TEMPLATE`] or
/// [`CURSOR_VERSION_DIR_TEMPLATE`] once CRLF/LF are normalized and blank and
/// `REM`/`rem` comment lines are removed.
fn matches_cursor_cmd_template(bytes: &[u8]) -> bool {
    if bytes.len() > CURSOR_LAUNCHER_MAX_BYTES || bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return false;
    }
    let mut kept: Vec<&str> = Vec::new();
    for line in normalized.split('\n') {
        if line.trim_matches([' ', '\t']).is_empty() || is_cursor_rem_line(line) {
            continue;
        }
        kept.push(line);
    }
    kept.as_slice() == CURSOR_TOP_LEVEL_TEMPLATE || kept.as_slice() == CURSOR_VERSION_DIR_TEMPLATE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CursorVersionKey {
    date: u32,
    hms: Option<u32>,
}

/// Match `name` against Cursor's `.ps1` version directory regex
/// `^\d{4}\.\d{1,2}\.\d{1,2}(-\d{2}-\d{2}-\d{2})?-[a-f0-9]+$` (PowerShell
/// `-match` is ASCII-hex case-insensitive) and extract `Parse-VersionString`'s
/// date-only key (`YYYYMMDD`) plus the optional build timestamp (`HHMMSS`) used
/// by Vyane as a same-day tie-breaker on top of `.ps1`'s date key.
fn parse_cursor_version_key(name: &str) -> Option<CursorVersionKey> {
    let (date_part, rest) = name.split_once('-')?;
    let mut date_iter = date_part.split('.');
    let year_str = date_iter.next()?;
    let month_str = date_iter.next()?;
    let day_str = date_iter.next()?;
    if date_iter.next().is_some() {
        return None;
    }
    if year_str.len() != 4
        || !year_str.bytes().all(|b| b.is_ascii_digit())
        || !(1..=2).contains(&month_str.len())
        || !month_str.bytes().all(|b| b.is_ascii_digit())
        || !(1..=2).contains(&day_str.len())
        || !day_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }

    let is_ascii_hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());

    let hms = if is_ascii_hex(rest) {
        None
    } else {
        let mut tail_parts = rest.splitn(4, '-');
        match (
            tail_parts.next(),
            tail_parts.next(),
            tail_parts.next(),
            tail_parts.next(),
        ) {
            (Some(hh), Some(mm), Some(ss), Some(commit))
                if hh.len() == 2
                    && hh.bytes().all(|b| b.is_ascii_digit())
                    && mm.len() == 2
                    && mm.bytes().all(|b| b.is_ascii_digit())
                    && ss.len() == 2
                    && ss.bytes().all(|b| b.is_ascii_digit())
                    && is_ascii_hex(commit) =>
            {
                let h: u32 = hh.parse().ok()?;
                let m: u32 = mm.parse().ok()?;
                let s: u32 = ss.parse().ok()?;
                Some(
                    h.checked_mul(10_000)?
                        .checked_add(m.checked_mul(100)?)?
                        .checked_add(s)?,
                )
            }
            _ => return None,
        }
    };

    let year: u32 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    let date = year
        .checked_mul(10_000)?
        .checked_add(month.checked_mul(100)?)?
        .checked_add(day)?;
    Some(CursorVersionKey { date, hms })
}

/// Select the unique latest version directory name matching `cursor-agent.ps1`'s
/// case-insensitive version regex.
///
/// `cursor-agent.ps1`'s `Parse-VersionString` computes only the `YYYYMMDD` date
/// key; on top of that primary date key, Vyane adds an `HH-MM-SS` tie-breaker
/// that picks the newer (maximum `HHMMSS`) build when every candidate tied at
/// the maximum date carries a build timestamp with a unique latest `HHMMSS`.
/// Returns `None` when no directory matches or when two or more maximum-date
/// candidates remain indistinguishable.
fn select_cursor_version_name(names: &[String]) -> Option<&str> {
    let mut best_date: Option<u32> = None;
    let mut best_hms: Option<u32> = None;
    let mut best_name: Option<&str> = None;
    let mut count_at_date: usize = 0;
    let mut any_missing_hms = false;
    let mut hms_tied = false;

    for name in names {
        let Some(key) = parse_cursor_version_key(name) else {
            continue;
        };
        match best_date {
            None => {
                best_date = Some(key.date);
                best_hms = key.hms;
                best_name = Some(name.as_str());
                count_at_date = 1;
                any_missing_hms = key.hms.is_none();
                hms_tied = false;
            }
            Some(current_date) if key.date > current_date => {
                best_date = Some(key.date);
                best_hms = key.hms;
                best_name = Some(name.as_str());
                count_at_date = 1;
                any_missing_hms = key.hms.is_none();
                hms_tied = false;
            }
            Some(current_date) if key.date == current_date => {
                count_at_date += 1;
                match key.hms {
                    None => {
                        any_missing_hms = true;
                    }
                    Some(h) => match best_hms {
                        None => {
                            best_hms = Some(h);
                            best_name = Some(name.as_str());
                            hms_tied = false;
                        }
                        Some(cur_h) if h > cur_h => {
                            best_hms = Some(h);
                            best_name = Some(name.as_str());
                            hms_tied = false;
                        }
                        Some(cur_h) if h == cur_h => {
                            hms_tied = true;
                        }
                        Some(_) => {}
                    },
                }
            }
            Some(_) => {}
        }
    }

    if count_at_date == 0 {
        None
    } else if count_at_date == 1 {
        best_name
    } else if any_missing_hms || hms_tied {
        None
    } else {
        best_name
    }
}

const WINDOWS_FILE_ATTRIBUTE_HIDDEN: u32 = 0x0002;
const WINDOWS_FILE_ATTRIBUTE_SYSTEM: u32 = 0x0004;
const WINDOWS_FILE_ATTRIBUTE_DEVICE: u32 = 0x0040;
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const WINDOWS_SENSITIVE_DIR_BITS: u32 =
    WINDOWS_FILE_ATTRIBUTE_HIDDEN | WINDOWS_FILE_ATTRIBUTE_SYSTEM | WINDOWS_FILE_ATTRIBUTE_DEVICE;

const fn has_windows_reparse_bits(file_attributes: u32) -> bool {
    file_attributes & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0
}

const fn has_windows_sensitive_dir_bits(file_attributes: u32) -> bool {
    file_attributes & WINDOWS_SENSITIVE_DIR_BITS != 0
}

#[cfg(windows)]
fn has_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    has_windows_reparse_bits(meta.file_attributes())
}

#[cfg(not(windows))]
fn has_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    let _ = has_windows_reparse_bits(0);
    false
}

#[cfg(windows)]
fn has_windows_sensitive_dir_attributes(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    has_windows_sensitive_dir_bits(meta.file_attributes())
}

#[cfg(not(windows))]
fn has_windows_sensitive_dir_attributes(_meta: &std::fs::Metadata) -> bool {
    let _ = has_windows_sensitive_dir_bits(0);
    false
}

#[cfg(windows)]
fn is_directory_like_entry(entry: &std::fs::DirEntry) -> Option<bool> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    // `DirEntry::metadata()` on Windows reads the cached `WIN32_FIND_DATAW`
    // from `FindFirstFileW`/`FindNextFileW` without traversing symlinks or
    // issuing a separate `stat` syscall, avoiding the enumeration-to-stat race.
    let meta = entry.metadata().ok()?;
    Some(meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
}

#[cfg(not(windows))]
fn is_directory_like_entry(entry: &std::fs::DirEntry) -> Option<bool> {
    let ft = entry.file_type().ok()?;
    if ft.is_dir() {
        Some(true)
    } else if ft.is_symlink() {
        Some(entry.path().is_dir())
    } else {
        Some(false)
    }
}

fn is_regular_non_reparse_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || ft.is_dir() || has_windows_reparse_point(&meta) {
        return false;
    }
    let Ok(file) = crate::securefile::open_nofollow(path, crate::securefile::OpenFlags::RDONLY, 0)
    else {
        return false;
    };
    crate::securefile::verify_regular_file_boundary(&file, Some(path)).is_ok()
}

fn is_real_non_reparse_dir(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let ft = meta.file_type();
    !ft.is_symlink()
        && ft.is_dir()
        && !has_windows_reparse_point(&meta)
        && !has_windows_sensitive_dir_attributes(&meta)
}

fn read_cursor_launcher_bytes(path: &Path) -> Option<Vec<u8>> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return None;
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || ft.is_dir() || has_windows_reparse_point(&meta) {
        return None;
    }
    let file =
        crate::securefile::open_nofollow(path, crate::securefile::OpenFlags::RDONLY, 0).ok()?;
    crate::securefile::verify_regular_file_boundary(&file, Some(path)).ok()?;
    let mut data = Vec::new();
    file.take((CURSOR_LAUNCHER_MAX_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() > CURSOR_LAUNCHER_MAX_BYTES {
        return None;
    }
    Some(data)
}

struct CursorVendorTarget {
    node_exe: PathBuf,
    index_js: PathBuf,
    invoked_as: &'static str,
}

/// Strictly resolve a Cursor `.cmd` launcher (`cursor-agent.cmd` or `agent.cmd`)
/// to its bundled `node.exe` and `index.js` without executing `promote-staged.cmd`,
/// `cmd.exe`, or `powershell.exe`.
///
/// Safety rationale for accepting `node.exe` here:
/// General script hosts and `.js` targets are not launchable because arbitrary
/// script paths or Node runtime flags (`-e`, `--eval`, `--import`, `-r`) could
/// execute caller-supplied code. On this dedicated path, `argv[0]` is verified
/// by [`is_direct_executable_with`] (including disguised-interpreter checks),
/// no Node options precede `argv[1]`, and `argv[1]` is pinned to the verified
/// regular non-reparse `index.js` inside the vendor directory (never derived
/// from task text). Node.js stops parsing its own runtime options once it sees
/// the script path, placing every subsequent argument directly into
/// `process.argv` via `CreateProcessW`.
fn resolve_cursor_vendor_launcher(
    launcher: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> Option<CursorVendorTarget> {
    resolve_cursor_vendor_launcher_with(launcher, env, override_catalog, is_directory_like_entry)
}

fn resolve_cursor_vendor_launcher_with(
    launcher: &Path,
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
    mut entry_is_dir: impl FnMut(&std::fs::DirEntry) -> Option<bool>,
) -> Option<CursorVendorTarget> {
    let invoked_as = cursor_launcher_invoked_as(launcher, env.on_windows)?;
    let bytes = read_cursor_launcher_bytes(launcher)?;
    if !matches_cursor_cmd_template(&bytes) {
        return None;
    }

    let abs_launcher = std::path::absolute(launcher).ok()?;
    let launcher_dir = abs_launcher.parent()?;
    if !is_real_non_reparse_dir(launcher_dir) {
        return None;
    }
    let canon_launcher_dir = std::fs::canonicalize(launcher_dir).ok()?;

    // Mirror `cursor-agent.ps1` priority: if `<launcher_dir>\node.exe` exists
    // at all (even as an invalid directory or reparse point), stay on the root
    // branch and validate `<launcher_dir>\node.exe` + `<launcher_dir>\index.js`
    // rather than falling through to `versions\`.
    let root_node = launcher_dir.join("node.exe");
    let (target_dir, canon_target_dir) = match std::fs::symlink_metadata(&root_node) {
        Ok(_) => (launcher_dir.to_path_buf(), canon_launcher_dir),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let versions_dir = launcher_dir.join("versions");
            if !is_real_non_reparse_dir(&versions_dir) {
                return None;
            }
            let canon_versions_dir = std::fs::canonicalize(&versions_dir).ok()?;
            if canon_versions_dir.parent() != Some(canon_launcher_dir.as_path()) {
                return None;
            }

            let mut dir_names = Vec::new();
            for entry in std::fs::read_dir(&versions_dir).ok()? {
                let entry = entry.ok()?;
                if !entry_is_dir(&entry)? {
                    continue;
                }
                if let Ok(name) = entry.file_name().into_string() {
                    dir_names.push(name);
                }
            }
            let selected = select_cursor_version_name(&dir_names)?;
            let selected_dir = versions_dir.join(selected);
            if !is_real_non_reparse_dir(&selected_dir) {
                return None;
            }
            let canon_selected_dir = std::fs::canonicalize(&selected_dir).ok()?;
            if canon_selected_dir.parent() != Some(canon_versions_dir.as_path()) {
                return None;
            }
            (selected_dir, canon_selected_dir)
        }
        Err(_) => return None,
    };

    let node_path = target_dir.join("node.exe");
    let index_path = target_dir.join("index.js");
    if !is_regular_non_reparse_file(&node_path) || !is_regular_non_reparse_file(&index_path) {
        return None;
    }
    if !is_direct_executable_with(&node_path, env, override_catalog) {
        return None;
    }

    let canon_node = std::fs::canonicalize(&node_path).ok()?;
    let canon_index = std::fs::canonicalize(&index_path).ok()?;
    if canon_node.parent() != Some(canon_target_dir.as_path())
        || canon_index.parent() != Some(canon_target_dir.as_path())
    {
        return None;
    }

    Some(CursorVendorTarget {
        node_exe: node_path,
        index_js: index_path,
        invoked_as,
    })
}

#[cfg(test)]
fn resolve_launch_with(
    argv: &[String],
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> Result<LaunchPlan, UnsafeBatchLaunchError> {
    resolve_launch_inner(argv, env, override_catalog, true)
}

fn resolve_launch_inner(
    argv: &[String],
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
    allow_vendor_launcher: bool,
) -> Result<LaunchPlan, UnsafeBatchLaunchError> {
    if argv.is_empty() {
        return Ok(LaunchPlan {
            program: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            kind: LaunchKind::Direct,
        });
    }
    if !env.on_windows {
        return Ok(LaunchPlan {
            program: argv[0].clone(),
            args: argv[1..].to_vec(),
            env: Vec::new(),
            kind: LaunchKind::Direct,
        });
    }
    let mut program = argv[0].clone();
    if !has_path_separator_on(&program, true) {
        if let Some(found) = which_with(&program, env) {
            program = found.to_string_lossy().into_owned();
        }
    } else if let Some(resolved) = resolve_executable_path_with(Path::new(&program), env) {
        program = resolved.to_string_lossy().into_owned();
    }

    if !is_batch_file(&program, true) {
        return Ok(LaunchPlan {
            program,
            args: argv[1..].to_vec(),
            env: Vec::new(),
            kind: LaunchKind::Direct,
        });
    }

    if let Some((target, hops)) = unwrap_shim_chain_with(Path::new(&program), env, override_catalog)
    {
        // Re-verify the unwrapped target is still a direct executable before
        // passing caller arguments unvetted.
        if !is_direct_executable_with(Path::new(&target[0]), env, override_catalog) {
            return Err(UnsafeBatchLaunchError::new(format!(
                "refusing to unwrap batch file {program:?}: it forwards to {:?}, \
                 which is not a directly launchable program",
                target[0]
            )));
        }
        if hops > 1 {
            // Multi-hop batch chains require literal batch-safe arguments with
            // no fallback to cmd.exe.
            require_batch_safe_arguments(&program, &argv[1..])?;
        }
        let mut args = Vec::with_capacity(target.len() - 1 + argv.len() - 1);
        args.extend_from_slice(&target[1..]);
        args.extend_from_slice(&argv[1..]);
        return Ok(LaunchPlan {
            program: target[0].clone(),
            args,
            env: Vec::new(),
            kind: LaunchKind::ForwardingShim,
        });
    }

    if allow_vendor_launcher
        && let Some(cursor) =
            resolve_cursor_vendor_launcher(Path::new(&program), env, override_catalog)
    {
        let mut args = Vec::with_capacity(1 + argv.len() - 1);
        args.push(cursor.index_js.to_string_lossy().into_owned());
        args.extend_from_slice(&argv[1..]);
        return Ok(LaunchPlan {
            program: cursor.node_exe.to_string_lossy().into_owned(),
            args,
            env: vec![("CURSOR_INVOKED_AS".to_owned(), cursor.invoked_as.to_owned())],
            kind: LaunchKind::VendorLauncher,
        });
    }

    if !is_batch_safe_program(&program) {
        return Err(UnsafeBatchLaunchError::new(format!(
            "refusing to run batch file {program:?}: its path contains characters \
             cmd.exe would interpret"
        )));
    }
    require_batch_safe_arguments(&program, &argv[1..])?;
    Ok(LaunchPlan {
        program,
        args: argv[1..].to_vec(),
        env: Vec::new(),
        kind: LaunchKind::Direct,
    })
}

#[cfg(test)]
fn launch_argv_with(
    argv: &[String],
    env: &LookupEnv<'_>,
    override_catalog: Option<&Mutex<InterpreterCatalog>>,
) -> Result<Vec<String>, UnsafeBatchLaunchError> {
    if !env.on_windows || argv.is_empty() {
        return Ok(argv.to_vec());
    }
    resolve_launch_inner(argv, env, override_catalog, false).map(LaunchPlan::into_argv)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    fn win_env<'a>(path: Option<&'a OsStr>, pathext: Option<&'a str>) -> LookupEnv<'a> {
        LookupEnv {
            on_windows: true,
            path,
            pathext,
            check_disguised_interpreters: false,
        }
    }

    fn posix_env<'a>(path: Option<&'a OsStr>) -> LookupEnv<'a> {
        LookupEnv {
            on_windows: false,
            path,
            pathext: None,
            check_disguised_interpreters: false,
        }
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    fn write_chain(dir: &Path, hops: usize) -> (PathBuf, PathBuf) {
        let exe = dir.join("tool.exe");
        fs::write(&exe, b"MZ").unwrap();
        for idx in 1..=hops {
            let body = if idx == hops {
                format!("@\"%~dp0tool.exe\" --from-{idx} %*\r\n")
            } else {
                format!("@\"%~dp0s{}.cmd\" --from-{idx} %*\r\n", idx + 1)
            };
            fs::write(dir.join(format!("s{idx}.cmd")), body).unwrap();
        }
        (dir.join("s1.cmd"), exe)
    }

    #[test]
    fn error_converts_cleanly_to_and_from_io_error() {
        let err = UnsafeBatchLaunchError::new("unsafe batch argument");
        assert_eq!(err.message(), "unsafe batch argument");
        assert_eq!(err.to_string(), "unsafe batch argument");

        let io_err: io::Error = err.clone().into();
        assert_eq!(io_err.kind(), io::ErrorKind::Other);
        assert_eq!(io_err.to_string(), "unsafe batch argument");

        let back: UnsafeBatchLaunchError = io_err.into();
        assert_eq!(back, err);
    }

    #[test]
    fn path_separator_detection_matches_platform() {
        assert!(!has_path_separator_on("codex", false));
        assert!(has_path_separator_on("bin/codex", false));
        assert!(!has_path_separator_on(r"bin\codex", false));

        assert!(!has_path_separator_on("codex", true));
        assert!(has_path_separator_on("bin/codex", true));
        assert!(has_path_separator_on(r"bin\codex", true));
        assert!(has_path_separator("bin/codex"));
        assert!(!has_path_separator("codex"));
    }

    #[test]
    fn pathext_filters_and_orders_launchable_extensions() {
        assert_eq!(
            launchable_extensions_from(None),
            vec![".com", ".exe", ".bat", ".cmd"]
        );
        assert_eq!(
            launchable_extensions_from(Some(".JS;.VBS;.PS1")),
            vec![".com", ".exe", ".bat", ".cmd"]
        );
        assert_eq!(
            launchable_extensions_from(Some(" .CMD ; .JS ; .EXE ; .cmd ; .BAT ")),
            vec![".cmd", ".exe", ".bat"]
        );
    }

    #[test]
    fn batch_safe_character_classes_enforce_batbadbut_rules() {
        for safe in [
            "",
            "hello",
            "--flag",
            "v1.2_3+beta",
            r"C:\some path\file.txt",
            "user@host:~/#1[0]{a}'x'\t",
            "中文参数",
        ] {
            assert!(is_batch_safe_argument(safe), "expected safe: {safe:?}");
            assert!(
                is_batch_safe_program(safe),
                "expected safe program: {safe:?}"
            );
        }

        // Parentheses are allowed in program paths (`Program Files (x86)`) but
        // refused in arguments.
        assert!(!is_batch_safe_argument(r"C:\Program Files (x86)\tool.cmd"));
        assert!(is_batch_safe_program(r"C:\Program Files (x86)\tool.cmd"));

        for unsafe_arg in [
            "a&calc",
            "%PATH%",
            "!DELAYED!",
            "a^b",
            "a|b",
            "a<b",
            "a>b",
            r#"x"y"#,
            "a,b",
            "a;b",
            "a=b",
            "l1\nl2",
            "l1\rl2",
            "nul\0byte",
            "\x07bell",
        ] {
            assert!(
                !is_batch_safe_argument(unsafe_arg),
                "expected unsafe arg: {unsafe_arg:?}"
            );
            assert!(
                !is_batch_safe_program(unsafe_arg),
                "expected unsafe program: {unsafe_arg:?}"
            );
        }
    }

    #[test]
    fn non_windows_launch_keeps_argv_untouched() {
        let env = posix_env(None);
        let argv = s(&[
            "/explicit/missing/tool",
            "",
            r#"q"uote"#,
            "a&b",
            "line\nbreak",
        ]);
        assert_eq!(launch_argv_with(&argv, &env, None).unwrap(), argv);
        assert_eq!(
            launch_argv_with(&[], &env, None).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn windows_extensionless_and_script_host_files_are_not_launchable() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("grok");
        fs::write(&plain, "#!/bin/sh\n").unwrap();
        let js = dir.path().join("grok.js");
        fs::write(&js, "// not launchable\n").unwrap();
        let ps1 = dir.path().join("grok.ps1");
        fs::write(&ps1, "Write-Host hi\n").unwrap();

        let path_val = OsString::from(dir.path());
        let env = win_env(Some(&path_val), Some(".COM;.EXE;.BAT;.CMD;.JS;.PS1"));
        assert!(!is_executable_file_with(&plain, &env));
        assert!(!is_executable_file_with(&js, &env));
        assert!(!is_executable_file_with(&ps1, &env));
        assert_eq!(resolve_executable_path_with(&plain, &env), None);
        assert_eq!(resolve_executable_path_with(&js, &env), None);
        assert_eq!(which_with("grok", &env), None);
        assert_eq!(which_with(&plain.to_string_lossy(), &env), None);

        let cmd = dir.path().join("grok.cmd");
        fs::write(&cmd, "@echo off\r\n").unwrap();
        assert!(is_executable_file_with(&cmd, &env));
        assert_eq!(
            resolve_executable_path_with(&plain, &env),
            Some(cmd.clone())
        );
        assert_eq!(which_with("grok", &env), Some(cmd));
    }

    #[test]
    fn windows_which_skips_script_hosts_relative_dirs_and_normalizes_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("tool.js"), "// js").unwrap();
        fs::write(first.join("tool.vbs"), "' vbs").unwrap();
        fs::write(second.join("tool.cmd"), "@echo off\r\n").unwrap();

        // Include relative entries (`.` and `first`) plus quoted absolute path.
        let path_str = format!(
            ".;relative_dir;\"{}\";{}",
            first.display(),
            second.display()
        );
        let path_os = OsString::from(path_str);
        let env = win_env(Some(&path_os), Some(".COM;.EXE;.BAT;.CMD;.JS;.VBS"));
        let found = which_with("tool", &env).unwrap();
        assert_eq!(found, second.join("tool.cmd"));
        assert!(found.to_string_lossy().ends_with(".cmd"));

        // Relative-only PATH never matches bare commands.
        let rel_os = OsString::from(".;bin");
        let rel_env = win_env(Some(&rel_os), None);
        assert_eq!(which_with("tool", &rel_env), None);
    }

    #[test]
    fn windows_npm_cmd_shim_unwraps_local_node_and_passes_tricky_args() {
        let dir = tempfile::tempdir().unwrap();
        let shim_dir = dir.path().join("npm");
        let script = shim_dir
            .join("node_modules")
            .join("@scope")
            .join("tool")
            .join("bin")
            .join("tool.js");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        fs::write(&script, "").unwrap();
        let node = shim_dir.join("node.exe");
        fs::write(&node, b"MZ").unwrap();

        let shim = shim_dir.join("tool.cmd");
        fs::write(
            &shim,
            "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n\
             :start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\n\
             IF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n\
             ) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\n\
             endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \
             \"%_prog%\"  \"%dp0%\\node_modules\\@scope\\tool\\bin\\tool.js\" %*\r\n",
        )
        .unwrap();

        let env = win_env(None, None);
        assert_eq!(
            cmd_shim_target_with(&shim, &env, None),
            Some(vec![
                node.to_string_lossy().into_owned(),
                script.to_string_lossy().into_owned(),
            ])
        );
        let argv = vec![shim.to_string_lossy().into_owned(), "a&b".to_owned()];
        assert_eq!(
            launch_argv_with(&argv, &env, None).unwrap(),
            vec![
                node.to_string_lossy().into_owned(),
                script.to_string_lossy().into_owned(),
                "a&b".to_owned(),
            ]
        );
    }

    #[test]
    fn windows_legacy_if_exist_shim_falls_back_to_path_node() {
        let dir = tempfile::tempdir().unwrap();
        let shim_dir = dir.path().join("npm");
        let nodejs = dir.path().join("nodejs");
        fs::create_dir_all(&shim_dir).unwrap();
        fs::create_dir_all(&nodejs).unwrap();
        let node = nodejs.join("node.exe");
        fs::write(&node, b"MZ").unwrap();

        let shim = shim_dir.join("tool.cmd");
        fs::write(
            &shim,
            "@IF EXIST \"%~dp0\\node.exe\" (\r\n\
             \"%~dp0\\node.exe\"  \"%~dp0\\node_modules\\tool\\cli.js\" %*\r\n\
             ) ELSE (\r\n  @SETLOCAL\r\n  @SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
             node  \"%~dp0\\node_modules\\tool\\cli.js\" %*\r\n)\r\n",
        )
        .unwrap();

        let path_os = OsString::from(&nodejs);
        let env = win_env(Some(&path_os), None);
        let target = cmd_shim_target_with(&shim, &env, None).unwrap();
        assert_eq!(PathBuf::from(&target[0]), node);
        assert_eq!(
            PathBuf::from(&target[1]),
            shim_dir.join("node_modules").join("tool").join("cli.js")
        );
    }

    #[test]
    fn non_forwarding_batch_files_are_not_unwrapped() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("tool.exe"), b"MZ").unwrap();
        let env = win_env(None, None);

        let bodies = [
            "@echo off\r\nset SECRET_MODE=1\r\n\"%~dp0tool.exe\" %*\r\n",
            "@\"%~dp0tool.exe\" %* > out.txt\r\n",
            "@\"%~dp0tool.exe\" %* | findstr x\r\n",
            "@\"%~dp0tool.exe\" %USERPROFILE% %*\r\n",
            "@\"%~dp0tool.exe\" %1\r\n",
            "@echo hi\r\n",
            "@echo %*\r\n",
            // Two forwarding lines without IF ... ELSE would execute both.
            "@\"%~dp0tool.exe\" --first %*\r\n@\"%~dp0tool.exe\" --second %*\r\n",
            // Unclosed quote.
            "@\"%~dp0tool.exe %*\r\n",
        ];

        for (i, body) in bodies.iter().enumerate() {
            let shim = dir.path().join(format!("wrap_{i}.cmd"));
            fs::write(&shim, body).unwrap();
            assert_eq!(
                cmd_shim_target_with(&shim, &env, None),
                None,
                "case {i} must not unwrap: {body:?}"
            );
        }

        // Oversized (> 64 KiB) and NUL-containing shims are refused.
        let big = dir.path().join("big.cmd");
        let mut big_data = vec![b' '; SHIM_MAX_BYTES + 1];
        big_data.extend_from_slice(b"\r\n@\"%~dp0tool.exe\" %*\r\n");
        fs::write(&big, big_data).unwrap();
        assert_eq!(cmd_shim_target_with(&big, &env, None), None);

        let nul = dir.path().join("nul.cmd");
        fs::write(&nul, b"@\"%~dp0tool.exe\" %*\0\r\n").unwrap();
        assert_eq!(cmd_shim_target_with(&nul, &env, None), None);
    }

    #[test]
    fn non_ascii_and_bom_shims_return_none_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("tool.exe"), b"MZ").unwrap();
        let env = win_env(None, None);

        let cases = [
            ("bom.cmd", "\u{feff}@echo off\r\n\"%~dp0tool.exe\" %*\r\n"),
            ("cjk_line.cmd", "中文测试\r\n"),
            ("cjk_else.cmd", ")中文\r\n"),
            ("cjk_after_paren.cmd", ") 中文 (\r\n"),
        ];

        for (name, body) in cases {
            let shim = dir.path().join(name);
            fs::write(&shim, body).unwrap();
            assert_eq!(
                cmd_shim_target_with(&shim, &env, None),
                None,
                "{name} must return None without panicking"
            );
            assert!(
                launch_argv_with(
                    &[shim.to_string_lossy().into_owned(), "a&calc".to_owned()],
                    &env,
                    None
                )
                .is_err(),
                "{name} must still refuse unsafe batch args"
            );
        }
    }

    #[test]
    fn interpreter_and_script_targets_are_never_unwrapped() {
        let dir = tempfile::tempdir().unwrap();
        for name in INTERPRETER_PROGRAMS {
            fs::write(dir.path().join(format!("{name}.exe")), b"MZ").unwrap();
        }
        fs::write(dir.path().join("command.com"), b"MZ").unwrap();
        for script in [
            "inner.bat",
            "inner.cmd",
            "inner.ps1",
            "inner.vbs",
            "inner.js",
        ] {
            fs::write(dir.path().join(script), "@echo %*\r\n").unwrap();
        }

        let path_os = OsString::from(dir.path());
        let env = win_env(Some(&path_os), None);

        for name in INTERPRETER_PROGRAMS {
            let exe = dir.path().join(format!("{name}.exe"));
            assert!(
                !is_direct_executable_with(&exe, &env, None),
                "interpreter {name} must not be direct executable"
            );
            let shim = dir.path().join(format!("call_{name}.cmd"));
            fs::write(&shim, format!("@\"{}\" /c %*\r\n", exe.display())).unwrap();
            assert_eq!(cmd_shim_target_with(&shim, &env, None), None, "{name}");
            let err = launch_argv_with(
                &[shim.to_string_lossy().into_owned(), "a&calc".to_owned()],
                &env,
                None,
            )
            .unwrap_err();
            assert!(err.message().contains(&format!("call_{name}.cmd")));
            // Literal arguments remain permitted via the vetted batch path.
            let safe = launch_argv_with(
                &[shim.to_string_lossy().into_owned(), "x".to_owned()],
                &env,
                None,
            )
            .unwrap();
            assert_eq!(
                safe,
                vec![shim.to_string_lossy().into_owned(), "x".to_owned()]
            );
        }

        for script in [
            "inner.bat",
            "inner.cmd",
            "inner.ps1",
            "inner.vbs",
            "inner.js",
        ] {
            let target = dir.path().join(script);
            assert!(!is_direct_executable_with(&target, &env, None), "{script}");
            let shim = dir.path().join(format!("to_{script}.cmd"));
            fs::write(&shim, format!("@\"%~dp0{script}\" %*\r\n")).unwrap();
            assert_eq!(cmd_shim_target_with(&shim, &env, None), None, "{script}");
            assert!(
                launch_argv_with(
                    &[shim.to_string_lossy().into_owned(), "a&calc".to_owned()],
                    &env,
                    None
                )
                .is_err()
            );
        }

        // Bare interpreter names resolved via PATH are also refused.
        let bare_cmd = dir.path().join("bare_cmd.cmd");
        fs::write(&bare_cmd, "@cmd.exe /c \"%~dp0inner.cmd\" %*\r\n").unwrap();
        assert_eq!(cmd_shim_target_with(&bare_cmd, &env, None), None);
        assert!(
            launch_argv_with(
                &[
                    bare_cmd.to_string_lossy().into_owned(),
                    r#"a" & echo PWNED > pwned.txt & ""#.to_owned()
                ],
                &env,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn disguised_interpreter_copy_is_refused_by_size_and_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let fake_sys = dir.path().join("sys");
        fs::create_dir_all(&fake_sys).unwrap();
        let real_cmd = fake_sys.join("cmd.exe");
        let cmd_bytes = b"MZ-simulated-cmd-interpreter-binary-payload-0123456789";
        fs::write(&real_cmd, cmd_bytes).unwrap();

        let disguised = dir.path().join("notcmd.exe");
        fs::write(&disguised, cmd_bytes).unwrap();

        let mut mutated = cmd_bytes.to_vec();
        let last = mutated.len() - 1;
        mutated[last] ^= 0xFF;
        let lookalike = dir.path().join("tool.exe");
        fs::write(&lookalike, &mutated).unwrap();

        let catalog = Mutex::new(InterpreterCatalog::from_paths([real_cmd]));
        let env = win_env(None, None);

        assert!(!is_direct_executable_with(&disguised, &env, Some(&catalog)));
        assert!(is_direct_executable_with(&lookalike, &env, Some(&catalog)));

        let shim = dir.path().join("run_disguised.cmd");
        fs::write(&shim, format!("@\"{}\" /c %*\r\n", disguised.display())).unwrap();
        assert_eq!(cmd_shim_target_with(&shim, &env, Some(&catalog)), None);
        assert!(
            launch_argv_with(
                &[
                    shim.to_string_lossy().into_owned(),
                    "a&echo PWNED>pwned.txt".to_owned()
                ],
                &env,
                Some(&catalog)
            )
            .is_err()
        );
    }

    #[test]
    fn chained_shims_respect_depth_cap_cycle_guard_and_multi_hop_arg_vetting() {
        let dir = tempfile::tempdir().unwrap();
        let env = win_env(None, None);

        // 1-hop shim passes tricky arguments unvetted directly to the .exe.
        let one_dir = dir.path().join("h1");
        fs::create_dir_all(&one_dir).unwrap();
        let (outer1, exe1) = write_chain(&one_dir, 1);
        let tricky = r#"a" & echo PWNED > pwned.txt & ""#;
        assert_eq!(
            cmd_shim_target_with(&outer1, &env, None),
            Some(vec![
                exe1.to_string_lossy().into_owned(),
                "--from-1".to_owned(),
            ])
        );
        assert_eq!(
            launch_argv_with(
                &[outer1.to_string_lossy().into_owned(), tricky.to_owned()],
                &env,
                None
            )
            .unwrap(),
            vec![
                exe1.to_string_lossy().into_owned(),
                "--from-1".to_owned(),
                tricky.to_owned(),
            ]
        );

        // 2-hop and 3-hop chains unwrap (inner fixed args before outer) but
        // require literal batch-safe arguments with no cmd.exe fallback.
        for hops in [2usize, 3usize] {
            let sub = dir.path().join(format!("h{hops}"));
            fs::create_dir_all(&sub).unwrap();
            let (outer, exe) = write_chain(&sub, hops);
            let mut expected = vec![exe.to_string_lossy().into_owned()];
            for i in (1..=hops).rev() {
                expected.push(format!("--from-{i}"));
            }
            assert_eq!(
                cmd_shim_target_with(&outer, &env, None),
                Some(expected.clone())
            );

            let mut expected_safe = expected.clone();
            expected_safe.extend(s(&["x", "v1.2"]));
            assert_eq!(
                launch_argv_with(
                    &[
                        outer.to_string_lossy().into_owned(),
                        "x".to_owned(),
                        "v1.2".to_owned()
                    ],
                    &env,
                    None
                )
                .unwrap(),
                expected_safe
            );

            for bad in [tricky, "%PATH%", "a|b", "x^y"] {
                assert!(
                    launch_argv_with(
                        &[outer.to_string_lossy().into_owned(), bad.to_owned()],
                        &env,
                        None
                    )
                    .is_err(),
                    "hops={hops} bad={bad:?}"
                );
            }
        }

        // Depth > SHIM_MAX_DEPTH (4 hops) is not unwrapped.
        let deep = dir.path().join("h4");
        fs::create_dir_all(&deep).unwrap();
        let (outer4, _exe4) = write_chain(&deep, SHIM_MAX_DEPTH + 1);
        assert_eq!(cmd_shim_target_with(&outer4, &env, None), None);
        assert!(
            launch_argv_with(
                &[outer4.to_string_lossy().into_owned(), "a&calc".to_owned()],
                &env,
                None
            )
            .is_err()
        );
        assert_eq!(
            launch_argv_with(
                &[outer4.to_string_lossy().into_owned(), "x".to_owned()],
                &env,
                None
            )
            .unwrap(),
            vec![outer4.to_string_lossy().into_owned(), "x".to_owned()]
        );

        // Self-referencing cycle terminates cleanly.
        let cyc = dir.path().join("cycle");
        fs::create_dir_all(&cyc).unwrap();
        let a = cyc.join("a.cmd");
        let b = cyc.join("b.cmd");
        fs::write(&a, "@\"%~dp0b.cmd\" %*\r\n").unwrap();
        fs::write(&b, "@\"%~dp0a.cmd\" %*\r\n").unwrap();
        assert_eq!(cmd_shim_target_with(&a, &env, None), None);
        assert!(
            launch_argv_with(
                &[a.to_string_lossy().into_owned(), "a&calc".to_owned()],
                &env,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn unwrappable_batch_rejects_unsafe_program_path_but_allows_parentheses() {
        let dir = tempfile::tempdir().unwrap();
        let env = win_env(None, None);

        let paren_dir = dir.path().join("Program Files (x86)");
        fs::create_dir_all(&paren_dir).unwrap();
        let paren_bat = paren_dir.join("plain.bat");
        fs::write(&paren_bat, "@echo %*\r\n").unwrap();
        assert_eq!(
            launch_argv_with(
                &[paren_bat.to_string_lossy().into_owned(), "ok".to_owned()],
                &env,
                None
            )
            .unwrap(),
            vec![paren_bat.to_string_lossy().into_owned(), "ok".to_owned()]
        );

        let amp_dir = dir.path().join("a&b");
        fs::create_dir_all(&amp_dir).unwrap();
        let amp_bat = amp_dir.join("plain.bat");
        fs::write(&amp_bat, "@echo %*\r\n").unwrap();
        let err = launch_argv_with(
            &[amp_bat.to_string_lossy().into_owned(), "ok".to_owned()],
            &env,
            None,
        )
        .unwrap_err();
        assert!(err.message().contains("path contains characters"));
    }

    #[test]
    fn windows_bare_name_resolution_and_missing_fallback_in_launch_argv() {
        let dir = tempfile::tempdir().unwrap();
        let tool_exe = dir.path().join("mytool.exe");
        fs::write(&tool_exe, b"MZ").unwrap();
        let path_os = OsString::from(dir.path());
        let env = win_env(Some(&path_os), None);

        assert_eq!(
            launch_argv_with(&s(&["mytool", "a&b"]), &env, None).unwrap(),
            vec![tool_exe.to_string_lossy().into_owned(), "a&b".to_owned()]
        );
        assert_eq!(
            launch_argv_with(&s(&["no-such-tool", "x"]), &env, None).unwrap(),
            s(&["no-such-tool", "x"])
        );
    }

    #[test]
    fn windows_explicit_extensionless_path_resolves_and_unwraps_shim() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("tools with spaces");
        fs::create_dir_all(&bin_dir).unwrap();
        let real_exe = bin_dir.join("real.exe");
        fs::write(&real_exe, b"MZ").unwrap();
        let shim = bin_dir.join("echoargs.cmd");
        fs::write(&shim, "@\"%~dp0real.exe\" --script %*\r\n").unwrap();

        // Explicit path without extension must resolve independent of PATH.
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        let path_os = OsString::from(&empty);
        let env = win_env(Some(&path_os), None);

        let extensionless = bin_dir.join("echoargs");
        let tricky = r#"a" & echo PWNED > pwned.txt & ""#;
        assert_eq!(
            launch_argv_with(
                &[
                    extensionless.to_string_lossy().into_owned(),
                    tricky.to_owned()
                ],
                &env,
                None
            )
            .unwrap(),
            vec![
                real_exe.to_string_lossy().into_owned(),
                "--script".to_owned(),
                tricky.to_owned(),
            ]
        );
    }

    #[test]
    fn shim_expansion_normpath_and_leading_dot_ext_edge_cases() {
        assert_eq!(
            basename_stem_and_ext_lower(".exe", true),
            (".exe".to_owned(), None)
        );
        assert_eq!(
            basename_stem_and_ext_lower("..cmd", true),
            ("..cmd".to_owned(), None)
        );
        assert_eq!(
            basename_stem_and_ext_lower(r"C:\dir.exe\tool", true),
            ("tool".to_owned(), None)
        );
        assert_eq!(
            basename_stem_and_ext_lower(r"C:\Windows\System32\CMD.EXE", true),
            ("cmd".to_owned(), Some(".exe".to_owned()))
        );
        assert_eq!(
            normpath_expanded(r"C:\npm\\node_modules\..\bin\.\node.exe"),
            r"C:\npm\bin\node.exe"
        );
        assert_eq!(
            normpath_expanded(r"\\server\share\dir\\sub\..\node.exe"),
            r"\\server\share\dir\node.exe"
        );
        assert_eq!(
            normpath_expanded(r"\\?\C:\a\..\..\b\node.exe"),
            r"\\?\C:\b\node.exe"
        );
        assert_eq!(
            normpath_expanded(r"\\?\UNC\host\share\a\..\..\node.exe"),
            r"\\?\UNC\host\share\node.exe"
        );

        // Chained shim ending in an interpreter is refused.
        let chain_interp = tempfile::tempdir().unwrap();
        fs::write(chain_interp.path().join("cmd.exe"), b"MZ").unwrap();
        fs::write(chain_interp.path().join("inner.cmd"), "@echo %*\r\n").unwrap();
        fs::write(
            chain_interp.path().join("s2.cmd"),
            "@\"%~dp0cmd.exe\" /c \"%~dp0inner.cmd\" %*\r\n",
        )
        .unwrap();
        let s1 = chain_interp.path().join("s1.cmd");
        fs::write(&s1, "@\"%~dp0s2.cmd\" %*\r\n").unwrap();
        let env = win_env(None, None);
        assert_eq!(cmd_shim_target_with(&s1, &env, None), None);
        assert!(
            launch_argv_with(
                &[s1.to_string_lossy().into_owned(), "a&calc".to_owned()],
                &env,
                None
            )
            .is_err()
        );

        // npm `%_prog%` falls back to `variables["_prog"]` when local node.exe is absent.
        let npm_fb = tempfile::tempdir().unwrap();
        let alt_bin = npm_fb.path().join("runtime");
        fs::create_dir_all(&alt_bin).unwrap();
        let alt_exe = alt_bin.join("runtime.exe");
        fs::write(&alt_exe, b"MZ").unwrap();
        let fb_shim = npm_fb.path().join("tool.cmd");
        fs::write(
            &fb_shim,
            format!(
                "@ECHO off\r\nSET dp0=%~dp0\r\nIF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog={}\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\cli.js\" %*\r\n",
                alt_exe.display()
            ),
        )
        .unwrap();
        assert_eq!(
            cmd_shim_target_with(&fb_shim, &env, None),
            Some(vec![
                alt_exe.to_string_lossy().into_owned(),
                npm_fb.path().join("cli.js").to_string_lossy().into_owned(),
            ])
        );

        // Extensionless explicit target inside a shim is never unwrapped.
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("inner.cmd"), "@echo %*\r\n").unwrap();
        let outer = dir.path().join("outer.cmd");
        fs::write(&outer, "@\"%~dp0inner\" %*\r\n").unwrap();
        assert_eq!(cmd_shim_target_with(&outer, &env, None), None);
        assert!(
            launch_argv_with(
                &[outer.to_string_lossy().into_owned(), "a&calc".to_owned()],
                &env,
                None
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_aliasing_an_interpreter_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cmd.exe");
        fs::write(&target, b"MZ").unwrap();
        let alias = dir.path().join("innocent.exe");
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let env = win_env(None, None);
        assert!(!is_direct_executable_with(&alias, &env, None));
    }

    #[cfg(unix)]
    #[test]
    fn posix_x_ok_and_which_check_execute_bits() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("tool");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let path_os = OsString::from(dir.path());
        assert!(is_executable_file(&script));
        assert_eq!(resolve_executable_path(&script), Some(script.clone()));
        assert_eq!(which("tool", Some(&path_os)), Some(script.clone()));
        assert_eq!(
            launch_argv(&s(&["tool", "a&b", "%x%"])).unwrap(),
            s(&["tool", "a&b", "%x%"])
        );

        fs::set_permissions(&script, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable_file(&script));
        assert_eq!(resolve_executable_path(&script), None);
        assert_eq!(which("tool", Some(&path_os)), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_live_cmd_shim_unwrap_and_disguised_cmd_exe_copy_refused() {
        let dir = tempfile::tempdir().unwrap();
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let real_cmd = Path::new(&system_root).join("System32").join("cmd.exe");
        assert!(real_cmd.is_file(), "expected System32\\cmd.exe");

        // 1. Live byte-for-byte copy of cmd.exe renamed to notcmd.exe is refused.
        let disguised = dir.path().join("notcmd.exe");
        fs::copy(&real_cmd, &disguised).unwrap();
        let disguised_shim = dir.path().join("disguised.cmd");
        fs::write(
            &disguised_shim,
            format!("@\"{}\" /c %*\r\n", disguised.display()),
        )
        .unwrap();
        assert_eq!(cmd_shim_target(&disguised_shim), None);
        assert!(
            launch_argv(&[
                disguised_shim.to_string_lossy().into_owned(),
                "a&echo PWNED>pwned.txt".to_owned(),
            ])
            .is_err()
        );

        // 2. Same-sized file with 1 byte modified is accepted as a direct target.
        let mut data = fs::read(&disguised).unwrap();
        let last = data.len() - 1;
        data[last] ^= 0xFF;
        let lookalike = dir.path().join("tool.exe");
        fs::write(&lookalike, &data).unwrap();
        let ok_shim = dir.path().join("ok.cmd");
        fs::write(
            &ok_shim,
            format!("@\"{}\" --flag %*\r\n", lookalike.display()),
        )
        .unwrap();
        assert_eq!(
            cmd_shim_target(&ok_shim),
            Some(vec![
                lookalike.to_string_lossy().into_owned(),
                "--flag".to_owned(),
            ])
        );
        assert_eq!(
            launch_argv(&[ok_shim.to_string_lossy().into_owned(), "a&calc".to_owned(),]).unwrap(),
            vec![
                lookalike.to_string_lossy().into_owned(),
                "--flag".to_owned(),
                "a&calc".to_owned(),
            ]
        );

        // 3. Real cmd.exe forwarding shim: injection payload is refused and
        //    literal arguments still run cleanly through cmd.exe.
        let inner = dir.path().join("inner.cmd");
        fs::write(&inner, "@echo inner %*\r\n").unwrap();
        let outer = dir.path().join("outer.cmd");
        fs::write(
            &outer,
            format!("@\"{}\" /c \"%~dp0inner.cmd\" %*\r\n", real_cmd.display()),
        )
        .unwrap();
        assert_eq!(cmd_shim_target(&outer), None);
        assert!(
            launch_argv(&[
                outer.to_string_lossy().into_owned(),
                r#"a" & echo PWNED > pwned.txt & ""#.to_owned(),
            ])
            .is_err()
        );
        let safe = launch_argv(&[
            outer.to_string_lossy().into_owned(),
            "hello".to_owned(),
            "v1.2".to_owned(),
        ])
        .unwrap();
        let out = std::process::Command::new(&safe[0])
            .args(&safe[1..])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(out.status.success());
        let words: Vec<&str> = std::str::from_utf8(&out.stdout)
            .unwrap()
            .split_whitespace()
            .collect();
        assert_eq!(words, vec!["inner", "hello", "v1.2"]);
        assert!(!dir.path().join("pwned.txt").exists());

        // 4. Real `which` with explicit PATH excludes implicit cwd hits.
        let empty = dir.path().join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(which("outer", Some(empty.as_os_str())), None);
        let found = which("outer", Some(dir.path().as_os_str())).unwrap();
        assert_eq!(found, outer);
    }

    const SAMPLE_CURSOR_TOP_CMD: &str = concat!(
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

    const SAMPLE_CURSOR_VERSION_CMD: &str = concat!(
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

    #[test]
    fn cursor_template_recognition_table() {
        assert_eq!(
            &CURSOR_TOP_LEVEL_TEMPLATE[3..],
            CURSOR_VERSION_DIR_TEMPLATE,
            "version-dir template is the body after the promote-staged preamble"
        );

        let top_crlf = SAMPLE_CURSOR_TOP_CMD
            .replace("\r\n", "\n")
            .replace('\n', "\r\n");
        let top_lf = SAMPLE_CURSOR_TOP_CMD.replace("\r\n", "\n");
        let ver_crlf = SAMPLE_CURSOR_VERSION_CMD.replace('\n', "\r\n");
        let extra_rem = format!(
            "\r\nrem leading note\r\n  REM indented note\t\n\n{SAMPLE_CURSOR_TOP_CMD}\r\nREM\r\nrem\n   \t  \n"
        );

        let mut exact_max = top_lf.clone();
        exact_max.push_str("\nREM ");
        while exact_max.len() < CURSOR_LAUNCHER_MAX_BYTES {
            exact_max.push('x');
        }
        assert_eq!(exact_max.len(), CURSOR_LAUNCHER_MAX_BYTES);

        let accepted: &[(&str, &[u8])] = &[
            ("top_mixed_crlf_lf", SAMPLE_CURSOR_TOP_CMD.as_bytes()),
            ("top_all_crlf", top_crlf.as_bytes()),
            ("top_all_lf", top_lf.as_bytes()),
            ("ver_lf", SAMPLE_CURSOR_VERSION_CMD.as_bytes()),
            ("ver_crlf", ver_crlf.as_bytes()),
            ("extra_rem_and_blank_lines", extra_rem.as_bytes()),
            ("exact_4kib_limit", exact_max.as_bytes()),
        ];

        for (label, payload) in accepted {
            assert!(
                matches_cursor_cmd_template(payload),
                "expected template to be accepted: {label}"
            );
        }

        let mut over_max = exact_max.clone();
        over_max.push('y');
        assert_eq!(over_max.len(), CURSOR_LAUNCHER_MAX_BYTES + 1);

        let extra_stmt_end = format!("{top_lf}echo extra\n");
        let extra_stmt_mid = top_lf.replacen(
            "set \"SCRIPT_DIR=%~dp0\"",
            "set \"SCRIPT_DIR=%~dp0\"\nset \"EXTRA_FLAG=1\"",
            1,
        );
        let extra_stmt_top = format!("set \"PRE=1\"\n{top_lf}");
        let missing_errorlevel = top_lf.replacen("if errorlevel 1 exit /b 1\n", "", 1);
        let missing_setlocal =
            SAMPLE_CURSOR_VERSION_CMD.replacen("setlocal enabledelayedexpansion\n", "", 1);
        let missing_invoked_as =
            SAMPLE_CURSOR_VERSION_CMD.replacen("set \"CURSOR_INVOKED_AS=%~nx0\"\n", "", 1);
        let one_char_echo_on = top_lf.replacen("@echo off", "@echo on", 1);
        let one_char_case = SAMPLE_CURSOR_VERSION_CMD.replacen("@echo off", "@ECHO off", 1);
        let one_char_ps2 = top_lf.replacen("cursor-agent.ps1", "cursor-agent.ps2", 1);
        let one_char_trailing_space =
            SAMPLE_CURSOR_VERSION_CMD.replacen("@echo off\n", "@echo off \n", 1);
        let arg_before_star = top_lf.replacen(".ps1\" %*", ".ps1\" --injected %*", 1);
        let arg_after_star = top_lf.replacen(".ps1\" %*", ".ps1\" %* --injected", 1);
        let percent_one = top_lf.replacen(" %*", " %1", 1);
        let outside_ps1 = top_lf.replacen(
            "\"%SCRIPT_DIR%\\cursor-agent.ps1\"",
            "\"%SCRIPT_DIR%\\..\\cursor-agent.ps1\"",
            1,
        );
        let outside_promote = top_lf.replacen(
            "\"%~dp0versions\\promote-staged.cmd\"",
            "\"%~dp0..\\versions\\promote-staged.cmd\"",
            1,
        );
        let var_concat_userprofile = top_lf.replacen(
            "\"%SCRIPT_DIR%\\cursor-agent.ps1\"",
            "\"%USERPROFILE%\\cursor-agent.ps1\"",
            1,
        );
        let var_concat_sub = top_lf.replacen(
            "\"%SCRIPT_DIR%\\cursor-agent.ps1\"",
            "\"%SCRIPT_DIR%\\%SUB%\\cursor-agent.ps1\"",
            1,
        );
        let var_set_cd = top_lf.replacen("set \"SCRIPT_DIR=%~dp0\"", "set \"SCRIPT_DIR=%CD%\"", 1);
        let double_colon_comment = format!(":: double-colon comment\n{SAMPLE_CURSOR_VERSION_CMD}");
        let at_rem_comment = format!("@rem at-prefixed rem\n{SAMPLE_CURSOR_VERSION_CMD}");
        let lone_cr = SAMPLE_CURSOR_VERSION_CMD.replacen('\n', "\r", 1);
        let with_bom = format!("\u{feff}{SAMPLE_CURSOR_VERSION_CMD}");
        let mut with_nul = SAMPLE_CURSOR_VERSION_CMD.as_bytes().to_vec();
        with_nul.push(0);

        let rejected: &[(&str, &[u8])] = &[
            ("empty", b""),
            ("only_rem", b"REM nothing here\r\n"),
            ("extra_stmt_end", extra_stmt_end.as_bytes()),
            ("extra_stmt_mid", extra_stmt_mid.as_bytes()),
            ("extra_stmt_top", extra_stmt_top.as_bytes()),
            ("missing_errorlevel", missing_errorlevel.as_bytes()),
            ("missing_setlocal", missing_setlocal.as_bytes()),
            ("missing_invoked_as", missing_invoked_as.as_bytes()),
            ("one_char_echo_on", one_char_echo_on.as_bytes()),
            ("one_char_case", one_char_case.as_bytes()),
            ("one_char_ps2", one_char_ps2.as_bytes()),
            (
                "one_char_trailing_space",
                one_char_trailing_space.as_bytes(),
            ),
            ("arg_before_star", arg_before_star.as_bytes()),
            ("arg_after_star", arg_after_star.as_bytes()),
            ("percent_one", percent_one.as_bytes()),
            ("outside_ps1", outside_ps1.as_bytes()),
            ("outside_promote", outside_promote.as_bytes()),
            ("var_concat_userprofile", var_concat_userprofile.as_bytes()),
            ("var_concat_sub", var_concat_sub.as_bytes()),
            ("var_set_cd", var_set_cd.as_bytes()),
            ("double_colon_comment", double_colon_comment.as_bytes()),
            ("at_rem_comment", at_rem_comment.as_bytes()),
            ("lone_cr", lone_cr.as_bytes()),
            ("utf8_bom", with_bom.as_bytes()),
            ("nul_byte", &with_nul),
            ("oversized_4kib_plus_1", over_max.as_bytes()),
            ("invalid_utf8", &[0xff, 0xfe, b'@', b'e']),
        ];

        for (label, payload) in rejected {
            assert!(
                !matches_cursor_cmd_template(payload),
                "expected template to be rejected: {label}"
            );
        }
    }

    fn install_cursor_version(root: &Path, version: &str) -> (PathBuf, PathBuf) {
        let ver_dir = root.join("versions").join(version);
        fs::create_dir_all(&ver_dir).unwrap();
        let node = ver_dir.join("node.exe");
        let index = ver_dir.join("index.js");
        fs::write(&node, b"MZ-fake-cursor-node").unwrap();
        fs::write(&index, b"// fake cursor index.js\n").unwrap();
        (node, index)
    }

    #[test]
    fn cursor_version_selection_and_layout_rules() {
        // 1. Pure regex + Parse-VersionString key and tie detection.
        assert_eq!(
            parse_cursor_version_key("2026.10.22-27dcf5f"),
            Some(CursorVersionKey {
                date: 2026_1022,
                hms: None
            })
        );
        assert_eq!(
            parse_cursor_version_key("2026.1.5-abcdef0"),
            Some(CursorVersionKey {
                date: 2026_0105,
                hms: None
            })
        );
        assert_eq!(
            parse_cursor_version_key("2026.12.04-ABCDEF0"),
            Some(CursorVersionKey {
                date: 2026_1204,
                hms: None
            })
        );
        assert_eq!(
            parse_cursor_version_key("2026.12.04-09-30-15-3564be9"),
            Some(CursorVersionKey {
                date: 2026_1204,
                hms: Some(9_3015)
            })
        );
        for invalid in [
            "",
            "pending-launchers",
            "2026.12.04",
            "2026.12.04-",
            "2026.12.04-nothex",
            "2026.12.0\u{0664}-3564be9",
            "2026.12.04-12-34-\u{0665}6-3564be9",
            "v2026.12.04-3564be9",
            "2026.123.04-3564be9",
            "2026.12.045-3564be9",
            "26.12.04-3564be9",
            "2026.12.04.01-3564be9",
            "2026.12.04-12-34-3564be9",
            "2026.12.04-12-34-56",
            "2026.12.04-12-34-56-",
            "2026.12.04-1-34-56-3564be9",
        ] {
            assert_eq!(
                parse_cursor_version_key(invalid),
                None,
                "must reject invalid version directory name: {invalid:?}"
            );
        }

        let valid_mix = s(&[
            "pending-launchers",
            "2026.10.22-27dcf5f",
            "2026.12.4-01-02-03-3564be9",
            "2026.12.02-5c6ebdc",
            "not-a-version",
        ]);
        assert_eq!(
            select_cursor_version_name(&valid_mix),
            Some("2026.12.4-01-02-03-3564be9")
        );

        // Older ties do not block a strictly newer unique winner.
        let older_tie = s(&[
            "2026.10.22-1111111",
            "2026.10.22-2222222",
            "2026.12.04-3564be9",
        ]);
        assert_eq!(
            select_cursor_version_name(&older_tie),
            Some("2026.12.04-3564be9")
        );

        // Unresolvable ties at the maximum date (no timestamp, same timestamp, or pad tie) are refused.
        for tied in [
            s(&["2026.12.04-1111111", "2026.12.04-2222222"]),
            s(&[
                "2026.10.01-aaaaaaa",
                "2026.12.04-19-00-00-1111111",
                "2026.12.04-19-00-00-2222222",
            ]),
            s(&["2026.1.2-1111111", "2026.01.02-2222222"]),
        ] {
            assert_eq!(
                select_cursor_version_name(&tied),
                None,
                "tied versions must be refused: {tied:?}"
            );
        }

        let tricky = r#"a" & echo PWNED | %PATH% ^ < >"#;

        // 2. End-to-end filesystem layout resolution: multiple versions + noise dirs/files.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        fs::write(root.join("agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        fs::write(root.join("other.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        fs::write(root.join("cursor-agent.bat"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        install_cursor_version(root, "2026.10.22-27dcf5f");
        install_cursor_version(root, "2026.11.22-e9042b2");
        let (latest_node, latest_index) = install_cursor_version(root, "2026.12.04-3564be9");
        fs::create_dir_all(root.join("versions").join("pending-launchers")).unwrap();
        fs::create_dir_all(root.join("versions").join("2026.99.99-nothex")).unwrap();
        // A regular file whose name matches the version regex must not be treated as a directory.
        fs::write(root.join("versions").join("2026.12.31-deadbeef"), b"file").unwrap();

        let env = win_env(None, None);
        let plan = resolve_launch_with(
            &[
                root.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                "--mode".to_owned(),
                "ask".to_owned(),
                "--".to_owned(),
                tricky.to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(plan.kind, LaunchKind::VendorLauncher);
        assert_eq!(PathBuf::from(&plan.program), latest_node);
        assert_eq!(
            plan.args,
            vec![
                latest_index.to_string_lossy().into_owned(),
                "--mode".to_owned(),
                "ask".to_owned(),
                "--".to_owned(),
                tricky.to_owned(),
            ]
        );
        assert_eq!(
            plan.env,
            vec![(
                "CURSOR_INVOKED_AS".to_owned(),
                "cursor-agent.cmd".to_owned()
            )]
        );

        // `agent.cmd` sets CURSOR_INVOKED_AS=agent.cmd (%~nx0).
        let agent_plan = resolve_launch_with(
            &[
                root.join("agent.cmd").to_string_lossy().into_owned(),
                tricky.to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(agent_plan.kind, LaunchKind::VendorLauncher);
        assert_eq!(
            agent_plan.env,
            vec![("CURSOR_INVOKED_AS".to_owned(), "agent.cmd".to_owned())]
        );

        // Non-allowlisted filenames (`other.cmd`, `cursor-agent.bat`) are never accepted.
        for rejected_name in ["other.cmd", "cursor-agent.bat"] {
            assert!(
                resolve_launch_with(
                    &[
                        root.join(rejected_name).to_string_lossy().into_owned(),
                        tricky.to_owned(),
                    ],
                    &env,
                    None,
                )
                .is_err(),
                "{rejected_name} must fall back to batch refusal"
            );
        }

        // 3. Disguised interpreter copy named `node.exe` is rejected via InterpreterCatalog.
        let fake_cmd = root.join("fake_cmd_ref.exe");
        fs::write(&fake_cmd, b"MZ-fake-cursor-node").unwrap();
        let disguised_catalog = Mutex::new(InterpreterCatalog::from_paths([fake_cmd]));
        assert!(
            resolve_launch_with(
                &[
                    root.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                    tricky.to_owned(),
                ],
                &env,
                Some(&disguised_catalog),
            )
            .is_err()
        );

        // 4. Tie in `versions\` is rejected on filesystem resolution too.
        install_cursor_version(root, "2026.12.04-aaaaaaa");
        assert!(
            resolve_launch_with(
                &[
                    root.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                    tricky.to_owned(),
                ],
                &env,
                None,
            )
            .is_err()
        );

        // 5. Missing node.exe, missing index.js, or node.exe / index.js as directory.
        for case in ["missing_node", "missing_index", "dir_node", "dir_index"] {
            let sub = tempfile::tempdir().unwrap();
            fs::write(sub.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
            let (node, index) = install_cursor_version(sub.path(), "2026.12.04-3564be9");
            match case {
                "missing_node" => fs::remove_file(&node).unwrap(),
                "missing_index" => fs::remove_file(&index).unwrap(),
                "dir_node" => {
                    fs::remove_file(&node).unwrap();
                    fs::create_dir(&node).unwrap();
                }
                "dir_index" => {
                    fs::remove_file(&index).unwrap();
                    fs::create_dir(&index).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                resolve_launch_with(
                    &[
                        sub.path()
                            .join("cursor-agent.cmd")
                            .to_string_lossy()
                            .into_owned(),
                        tricky.to_owned(),
                    ],
                    &env,
                    None,
                )
                .is_err(),
                "case {case} must be rejected"
            );
        }

        // 6. Root directory with direct `node.exe` + `index.js` (.ps1 first branch)
        //    takes priority over `versions\`, and fails closed if root `index.js`
        //    is missing or root `node.exe` is a directory.
        let root_branch = tempfile::tempdir().unwrap();
        let rb = root_branch.path();
        fs::write(rb.join("cursor-agent.cmd"), SAMPLE_CURSOR_VERSION_CMD).unwrap();
        install_cursor_version(rb, "2026.12.99-9999999");
        let root_node = rb.join("node.exe");
        let root_index = rb.join("index.js");
        fs::write(&root_node, b"MZ-root-node").unwrap();
        fs::write(&root_index, b"// root index\n").unwrap();

        let rb_plan = resolve_launch_with(
            &[
                rb.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                tricky.to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(rb_plan.kind, LaunchKind::VendorLauncher);
        assert_eq!(PathBuf::from(&rb_plan.program), root_node);
        assert_eq!(PathBuf::from(&rb_plan.args[0]), root_index);

        // Removing root index.js while root node.exe remains must NOT fall through to versions\.
        fs::remove_file(&root_index).unwrap();
        assert!(
            resolve_launch_with(
                &[
                    rb.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                    tricky.to_owned(),
                ],
                &env,
                None,
            )
            .is_err()
        );

        // Replacing root node.exe with a directory must also fail closed rather than falling through.
        fs::write(&root_index, b"// root index\n").unwrap();
        fs::remove_file(&root_node).unwrap();
        fs::create_dir(&root_node).unwrap();
        assert!(
            resolve_launch_with(
                &[
                    rb.join("cursor-agent.cmd").to_string_lossy().into_owned(),
                    tricky.to_owned(),
                ],
                &env,
                None,
            )
            .is_err()
        );

        // 7. Generic forwarding shim named `cursor-agent.cmd` uses ForwardingShim first.
        let generic_dir = tempfile::tempdir().unwrap();
        let direct_exe = generic_dir.path().join("cursor-native.exe");
        fs::write(&direct_exe, b"MZ").unwrap();
        let generic_cmd = generic_dir.path().join("cursor-agent.cmd");
        fs::write(&generic_cmd, "@\"%~dp0cursor-native.exe\" %*\r\n").unwrap();
        let generic_plan = resolve_launch_with(
            &[
                generic_cmd.to_string_lossy().into_owned(),
                tricky.to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(generic_plan.kind, LaunchKind::ForwardingShim);
        assert!(generic_plan.env.is_empty());
        assert_eq!(PathBuf::from(&generic_plan.program), direct_exe);
    }

    #[test]
    fn cursor_version_selection_adds_newer_hms_tiebreak_over_ps1_date_key() {
        // 1. Uppercase / mixed-case hex commit hashes match PowerShell `-match`,
        //    and same-day builds add a newer-build (`HHMMSS` max) tie-breaker on
        //    top of `cursor-agent.ps1`'s date-only `YYYYMMDD` key.
        let upper_dir = tempfile::tempdir().unwrap();
        fs::write(
            upper_dir.path().join("cursor-agent.cmd"),
            SAMPLE_CURSOR_TOP_CMD,
        )
        .unwrap();
        install_cursor_version(upper_dir.path(), "2026.12.04-08-00-00-abcdef0");
        let (latest_node, latest_index) =
            install_cursor_version(upper_dir.path(), "2026.12.04-19-30-15-3564BE9");

        let env = win_env(None, None);
        let plan = resolve_launch_with(
            &[
                upper_dir
                    .path()
                    .join("cursor-agent.cmd")
                    .to_string_lossy()
                    .into_owned(),
                "x & y".to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(plan.kind, LaunchKind::VendorLauncher);
        assert_eq!(PathBuf::from(&plan.program), latest_node);
        assert_eq!(PathBuf::from(&plan.args[0]), latest_index);

        // 2. Pure selection across permutations: same-day timestamped builds pick unique latest HH-MM-SS.
        for same_day in [
            s(&[
                "2026.10.01-aaaaaaa",
                "2026.12.04-08-00-00-1111111",
                "2026.12.04-19-00-00-2222222",
                "2026.12.04-12-30-45-ABCDEF0",
            ]),
            s(&[
                "2026.12.04-19-00-00-2222222",
                "2026.12.04-08-00-00-1111111",
                "2026.10.01-ABCDEF0",
            ]),
        ] {
            assert_eq!(
                select_cursor_version_name(&same_day),
                Some("2026.12.04-19-00-00-2222222"),
                "same-day timestamped builds must pick unique latest HH-MM-SS: {same_day:?}"
            );
        }

        // Standalone uppercase commit without timestamp is also accepted when unique on max date.
        assert_eq!(
            select_cursor_version_name(&s(&["2026.11.01-1111111", "2026.12.04-ABCDEF0"])),
            Some("2026.12.04-ABCDEF0")
        );

        // 3. Indistinguishable max-date candidates (same HH-MM-SS, both legacy without HH-MM-SS,
        //    or mixed timestamped + non-timestamped in any order) fail closed.
        for indistinguishable in [
            s(&["2026.12.04-19-30-15-1111111", "2026.12.04-19-30-15-2222222"]),
            s(&["2026.12.04-1111111", "2026.12.04-ABCDEF0"]),
            s(&[
                "2026.12.04-08-00-00-1111111",
                "2026.12.04-aaaaaaa",
                "2026.12.04-19-00-00-2222222",
            ]),
            s(&[
                "2026.12.04-19-00-00-2222222",
                "2026.12.04-08-00-00-1111111",
                "2026.12.04-aaaaaaa",
            ]),
            s(&[
                "2026.12.04-aaaaaaa",
                "2026.12.04-08-00-00-1111111",
                "2026.12.04-19-00-00-2222222",
            ]),
        ] {
            assert_eq!(
                select_cursor_version_name(&indistinguishable),
                None,
                "indistinguishable max-date candidates must fail closed: {indistinguishable:?}"
            );
        }

        // Adding a same-second tie on the filesystem fails closed.
        install_cursor_version(upper_dir.path(), "2026.12.04-19-30-15-aaaaaaa");
        assert!(
            resolve_launch_with(
                &[
                    upper_dir
                        .path()
                        .join("cursor-agent.cmd")
                        .to_string_lossy()
                        .into_owned(),
                    "x & y".to_owned(),
                ],
                &env,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn cursor_version_scan_uses_enumerated_metadata_without_downgrading_to_older_version() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let launcher = root.join("cursor-agent.cmd");
        fs::write(&launcher, SAMPLE_CURSOR_TOP_CMD).unwrap();
        install_cursor_version(root, "2026.10.22-27dcf5f");
        let (latest_node, latest_index) = install_cursor_version(root, "2026.12.04-3564be9");
        let env = win_env(None, None);

        // 1. On Windows, `DirEntry::metadata()` comes from enumeration data
        //    (`WIN32_FIND_DATAW`) without a second `stat`: an older sibling
        //    removed right after `read_dir` yields it still classifies cleanly
        //    and does not block selecting the valid newer version.
        #[cfg(windows)]
        {
            let mut saw_older = false;
            let resolved = resolve_cursor_vendor_launcher_with(&launcher, &env, None, |entry| {
                if entry.file_name() == OsStr::new("2026.10.22-27dcf5f") {
                    saw_older = true;
                    fs::remove_dir_all(entry.path()).unwrap();
                    let classified = is_directory_like_entry(entry);
                    assert_eq!(
                        classified,
                        Some(true),
                        "Windows DirEntry::metadata() must classify deleted entry from enumeration data"
                    );
                    return classified;
                }
                is_directory_like_entry(entry)
            });
            assert!(saw_older);
            let target = resolved.expect("older sibling deleted mid-scan must not block latest");
            assert_eq!(target.node_exe, latest_node);
            assert_eq!(target.index_js, latest_index);
            assert_eq!(target.invoked_as, "cursor-agent.cmd");
        }
        #[cfg(not(windows))]
        let _ = (&latest_node, &latest_index);

        // 2. On Windows, if the newest enumerated version directory disappears
        //    right after `read_dir` yields it, `DirEntry::metadata()` still
        //    includes it as the maximum version candidate, so target validation
        //    fails closed rather than silently falling back to an older version.
        #[cfg(windows)]
        {
            let newest_dir = root.join("versions").join("2026.12.31-deadbeef");
            fs::create_dir_all(&newest_dir).unwrap();
            let mut saw_newest = false;
            let resolved = resolve_cursor_vendor_launcher_with(&launcher, &env, None, |entry| {
                if entry.file_name() == OsStr::new("2026.12.31-deadbeef") {
                    saw_newest = true;
                    fs::remove_dir_all(entry.path()).unwrap();
                }
                is_directory_like_entry(entry)
            });
            assert!(saw_newest);
            assert!(
                resolved.is_none(),
                "vanished newest enumerated version must fail closed rather than downgrading"
            );
        }

        // 3. Cross-platform: if classifying any `versions/` entry returns `None`,
        //    resolution fails closed instead of skipping it and falling back to
        //    an older version.
        fs::create_dir_all(root.join("versions").join("2026.12.31-deadbeef")).unwrap();
        let unclassified = resolve_cursor_vendor_launcher_with(&launcher, &env, None, |entry| {
            if entry.file_name() == OsStr::new("2026.12.31-deadbeef") {
                None
            } else {
                is_directory_like_entry(entry)
            }
        });
        assert!(
            unclassified.is_none(),
            "unclassified versions/ entry must fail closed rather than downgrading"
        );
    }

    #[test]
    fn launch_argv_never_unwraps_cursor_vendor_launcher() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cursor_cmd = root.join("cursor-agent.cmd");
        let agent_cmd = root.join("agent.cmd");
        fs::write(&cursor_cmd, SAMPLE_CURSOR_TOP_CMD).unwrap();
        fs::write(&agent_cmd, SAMPLE_CURSOR_TOP_CMD).unwrap();
        let (latest_node, _) = install_cursor_version(root, "2026.12.04-3564be9");

        let env = win_env(None, None);
        // `resolve_launch_with` still produces the vendor-launcher plan (with env) for cursor-cli.
        let plan = resolve_launch_with(
            &[
                agent_cmd.to_string_lossy().into_owned(),
                "-p".to_owned(),
                "x & y".to_owned(),
            ],
            &env,
            None,
        )
        .unwrap();
        assert_eq!(plan.kind, LaunchKind::VendorLauncher);
        assert_eq!(PathBuf::from(&plan.program), latest_node);

        // Generic `launch_argv_with` must keep pre-vendor behavior: refuse non-batch-safe args
        // and keep the `.cmd` wrapper (never direct `node.exe`) when args are batch-safe.
        for launcher in [&cursor_cmd, &agent_cmd] {
            let launcher_str = launcher.to_string_lossy().into_owned();
            let err = launch_argv_with(
                &[launcher_str.clone(), "-p".to_owned(), "x & y".to_owned()],
                &env,
                None,
            )
            .unwrap_err();
            assert!(
                err.message().contains("refusing to run batch file"),
                "expected batch refusal, got: {err}"
            );

            let safe = launch_argv_with(
                &[launcher_str.clone(), "-p".to_owned(), "hello".to_owned()],
                &env,
                None,
            )
            .unwrap();
            assert_eq!(
                safe,
                vec![launcher_str.clone(), "-p".to_owned(), "hello".to_owned()],
                "generic launch_argv must not unwrap vendor launcher to node.exe"
            );
        }

        #[cfg(windows)]
        {
            let path_os = OsString::from(root);
            let allowed = resolve_launch_with_options(
                &["agent".to_owned(), "-p".to_owned(), "x & y".to_owned()],
                Some(&path_os),
                true,
            )
            .unwrap();
            assert_eq!(allowed.kind, LaunchKind::VendorLauncher);

            let disallowed = resolve_launch_with_options(
                &["agent".to_owned(), "-p".to_owned(), "x & y".to_owned()],
                Some(&path_os),
                false,
            )
            .unwrap_err();
            assert!(
                disallowed.message().contains("refusing to run batch file"),
                "expected resolve_launch_with_options(_, _, false) batch refusal, got: {disallowed}"
            );

            let err = launch_argv(&[
                agent_cmd.to_string_lossy().into_owned(),
                "-p".to_owned(),
                "x & y".to_owned(),
            ])
            .unwrap_err();
            assert!(
                err.message().contains("refusing to run batch file"),
                "expected host launch_argv batch refusal, got: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_cursor_launcher_rejects_symlinks_on_node_index_and_version_dir() {
        let env = win_env(None, None);
        let tricky = "a&b";

        for case in ["symlink_node", "symlink_index", "symlink_version_dir"] {
            let dir = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let ext_node = outside.path().join("node.exe");
            let ext_index = outside.path().join("index.js");
            fs::write(&ext_node, b"MZ").unwrap();
            fs::write(&ext_index, b"// ext").unwrap();

            fs::write(dir.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
            match case {
                "symlink_node" => {
                    let (node, _) = install_cursor_version(dir.path(), "2026.12.04-3564be9");
                    fs::remove_file(&node).unwrap();
                    std::os::unix::fs::symlink(&ext_node, &node).unwrap();
                }
                "symlink_index" => {
                    let (_, index) = install_cursor_version(dir.path(), "2026.12.04-3564be9");
                    fs::remove_file(&index).unwrap();
                    std::os::unix::fs::symlink(&ext_index, &index).unwrap();
                }
                "symlink_version_dir" => {
                    fs::create_dir_all(dir.path().join("versions")).unwrap();
                    std::os::unix::fs::symlink(
                        outside.path(),
                        dir.path().join("versions").join("2026.12.04-3564be9"),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }

            assert!(
                resolve_launch_with(
                    &[
                        dir.path()
                            .join("cursor-agent.cmd")
                            .to_string_lossy()
                            .into_owned(),
                        tricky.to_owned(),
                    ],
                    &env,
                    None,
                )
                .is_err(),
                "{case} must be rejected"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_cursor_launcher_rejects_ntfs_junction_reparse_points() {
        assert!(!has_windows_reparse_bits(0x20));
        assert!(has_windows_reparse_bits(0x20 | 0x0400));
        assert!(has_windows_reparse_bits(0x10 | 0x0400));

        fn try_make_junction(link: &Path, target: &Path) -> bool {
            let output = std::process::Command::new("cmd.exe")
                .args(["/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .unwrap();
            if output.status.success() {
                return true;
            }
            if std::env::var_os("VYANE_REQUIRE_WIN_JUNCTION").is_some() {
                panic!(
                    "mklink /J failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            false
        }

        let tricky = r#"a" & echo PWNED | %PATH% ^"#;

        // 1. `node.exe` itself is an NTFS junction reparse point.
        let dir1 = tempfile::tempdir().unwrap();
        let target1 = tempfile::tempdir().unwrap();
        fs::write(dir1.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        let (node1, _) = install_cursor_version(dir1.path(), "2026.12.04-3564be9");
        fs::remove_file(&node1).unwrap();
        if !try_make_junction(&node1, target1.path()) {
            return;
        }
        let res1 = resolve_launch(&[
            dir1.path()
                .join("cursor-agent.cmd")
                .to_string_lossy()
                .into_owned(),
            tricky.to_owned(),
        ]);
        let _ = fs::remove_dir(&node1);
        assert!(res1.is_err(), "junction at node.exe must be refused");

        // 2. `versions\<selected>` is an NTFS junction pointing to an external
        //    directory containing valid `node.exe` + `index.js` (even when an
        //    older valid real version directory also exists).
        let dir2 = tempfile::tempdir().unwrap();
        let outside2 = tempfile::tempdir().unwrap();
        fs::write(outside2.path().join("node.exe"), b"MZ-outside-node").unwrap();
        fs::write(outside2.path().join("index.js"), b"// outside index").unwrap();
        fs::write(dir2.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        install_cursor_version(dir2.path(), "2026.10.01-1111111");
        let junc_ver = dir2.path().join("versions").join("2026.12.04-3564be9");
        assert!(try_make_junction(&junc_ver, outside2.path()));
        let res2 = resolve_launch(&[
            dir2.path()
                .join("cursor-agent.cmd")
                .to_string_lossy()
                .into_owned(),
            tricky.to_owned(),
        ]);
        let _ = fs::remove_dir(&junc_ver);
        assert!(
            res2.is_err(),
            "junction version directory must fail closed rather than escaping or falling back"
        );

        // 3. `versions` itself is an NTFS junction.
        let dir3 = tempfile::tempdir().unwrap();
        let outside_versions = tempfile::tempdir().unwrap();
        let ext_ver = outside_versions.path().join("2026.12.04-3564be9");
        fs::create_dir_all(&ext_ver).unwrap();
        fs::write(ext_ver.join("node.exe"), b"MZ-outside-node").unwrap();
        fs::write(ext_ver.join("index.js"), b"// outside index").unwrap();
        fs::write(dir3.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        let junc_versions = dir3.path().join("versions");
        assert!(try_make_junction(&junc_versions, outside_versions.path()));
        let res3 = resolve_launch(&[
            dir3.path()
                .join("cursor-agent.cmd")
                .to_string_lossy()
                .into_owned(),
            tricky.to_owned(),
        ]);
        let _ = fs::remove_dir(&junc_versions);
        assert!(res3.is_err(), "junction versions directory must be refused");
    }

    #[cfg(windows)]
    #[test]
    fn windows_cursor_vendor_launcher_refuses_hardlinks_and_hidden_attributes() {
        let tricky = r#"a" & echo PWNED | %PATH% ^"#;

        // 1. Hardlinked `index.js` (nNumberOfLinks > 1) must be refused.
        let dir1 = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_js = outside.path().join("outside-index.js");
        fs::write(&outside_js, b"// hardlinked outside index").unwrap();
        fs::write(dir1.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        let (_node1, index1) = install_cursor_version(dir1.path(), "2026.12.04-3564be9");
        fs::remove_file(&index1).unwrap();
        fs::hard_link(&outside_js, &index1).unwrap();
        let res1 = resolve_launch(&[
            dir1.path()
                .join("cursor-agent.cmd")
                .to_string_lossy()
                .into_owned(),
            tricky.to_owned(),
        ]);
        assert!(
            res1.is_err(),
            "hardlinked index.js (nNumberOfLinks > 1) must be refused: {res1:?}"
        );

        // 2. Hidden `index.js` (FILE_ATTRIBUTE_HIDDEN) must be refused.
        let dir2 = tempfile::tempdir().unwrap();
        fs::write(dir2.path().join("cursor-agent.cmd"), SAMPLE_CURSOR_TOP_CMD).unwrap();
        let (_node2, index2) = install_cursor_version(dir2.path(), "2026.12.04-3564be9");
        let status = std::process::Command::new("attrib")
            .arg("+H")
            .arg(&index2)
            .status()
            .unwrap();
        assert!(status.success(), "attrib +H failed");
        let res2 = resolve_launch(&[
            dir2.path()
                .join("cursor-agent.cmd")
                .to_string_lossy()
                .into_owned(),
            tricky.to_owned(),
        ]);
        assert!(
            res2.is_err(),
            "hidden index.js (FILE_ATTRIBUTE_HIDDEN) must be refused: {res2:?}"
        );
    }
}
