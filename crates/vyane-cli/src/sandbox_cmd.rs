//! `vyane sandbox agy {status,doctor,login,reap,uninstall}`.
//!
//! Read-only probes (`status`, `doctor`) never create directories, register an
//! AppContainer profile, or read credential contents. Operational commands
//! (`login`, `reap`, `uninstall`) enforce strict fail-closed validation on the
//! sandbox root and fixed `vyane.agy` profile boundary.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use serde::Serialize;

use crate::cli::{
    SandboxAgyCommand, SandboxAgyDoctorArgs, SandboxAgyLoginArgs, SandboxAgyReapArgs,
    SandboxAgyStatusArgs, SandboxAgyUninstallArgs, SandboxCommand,
};

pub const SANDBOX_AGY_SCHEMA: &str = "vyane-sandbox-agy.v1";

#[cfg(not(windows))]
const UNSUPPORTED_MESSAGE: &str =
    "Windows AppContainer sandbox for agy is supported only on Windows";

#[cfg(not(windows))]
#[derive(Serialize)]
struct UnsupportedReport<'a> {
    schema: &'static str,
    command: &'a str,
    supported_platform: bool,
    status: &'static str,
    available: bool,
    message: &'static str,
}

#[cfg(windows)]
#[derive(Serialize)]
struct StatusReport {
    schema: &'static str,
    command: &'static str,
    supported_platform: bool,
    status: &'static str,
    available: bool,
    registered: bool,
    initialized: bool,
    backup_exclusions: bool,
    login_store_present: bool,
    root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[cfg(windows)]
#[derive(Serialize)]
struct DoctorReport {
    schema: &'static str,
    command: &'static str,
    supported_platform: bool,
    status: &'static str,
    available: bool,
    registered: bool,
    initialized: bool,
    sddl_valid: bool,
    backup_exclusions: bool,
    login_store_present: bool,
    orphan_workdirs: usize,
    token_leak_hits: usize,
    agy_binary_available: bool,
    agy_binary_reason: &'static str,
    root: String,
    issues: Vec<String>,
}

#[cfg(windows)]
#[derive(Serialize)]
struct LoginReport {
    schema: &'static str,
    command: &'static str,
    supported_platform: bool,
    status: &'static str,
    exit_code: u32,
    available: bool,
    registered: bool,
    initialized: bool,
    backup_exclusions: bool,
    login_store_present: bool,
    root: String,
}

#[cfg(windows)]
#[derive(Serialize)]
struct ReapReport {
    schema: &'static str,
    command: &'static str,
    supported_platform: bool,
    status: &'static str,
    reaped_workdirs: usize,
    root: String,
}

#[cfg(windows)]
#[derive(Serialize)]
struct UninstallReport {
    schema: &'static str,
    command: &'static str,
    supported_platform: bool,
    status: &'static str,
    profile_deleted: bool,
    root_removed: bool,
    registered: bool,
    root_exists: bool,
    root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub async fn run(command: SandboxCommand) -> Result<ExitCode> {
    match command {
        SandboxCommand::Agy(sub) => run_agy(sub).await,
    }
}

async fn run_agy(command: SandboxAgyCommand) -> Result<ExitCode> {
    match command {
        SandboxAgyCommand::Status(args) => Ok(run_status(args)),
        SandboxAgyCommand::Doctor(args) => Ok(run_doctor(args)),
        SandboxAgyCommand::Login(args) => run_login(args).await,
        SandboxAgyCommand::Reap(args) => Ok(run_reap(args)),
        SandboxAgyCommand::Uninstall(args) => Ok(run_uninstall(args)),
    }
}

fn resolve_root_and_profile(
    root_override: Option<&Path>,
) -> std::result::Result<(PathBuf, String), String> {
    let root =
        vyane_harness::agy::agy_appcontainer_root(root_override).map_err(|err| err.to_string())?;
    let profile = vyane_win_sandbox::resolve_active_profile().map_err(|err| err.to_string())?;
    Ok((root, profile))
}

fn config_failure(message: &str) -> ExitCode {
    eprintln!("{}", crate::output::format_error_line(message));
    ExitCode::from(2)
}

#[cfg(not(windows))]
fn emit_unsupported(command: &str, json: bool) -> ExitCode {
    if json {
        let report = UnsupportedReport {
            schema: SANDBOX_AGY_SCHEMA,
            command,
            supported_platform: false,
            status: "unsupported_platform",
            available: false,
            message: UNSUPPORTED_MESSAGE,
        };
        if !write_json(&report) {
            return write_failed();
        }
    } else {
        eprintln!("{}", crate::output::format_error_line(UNSUPPORTED_MESSAGE));
    }
    ExitCode::from(1)
}

fn run_status(args: SandboxAgyStatusArgs) -> ExitCode {
    let (root, profile) = match resolve_root_and_profile(args.root.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return config_failure(&msg),
    };
    #[cfg(not(windows))]
    {
        let _ = (&root, &profile);
        emit_unsupported("status", args.json)
    }
    #[cfg(windows)]
    {
        match vyane_win_sandbox::status_with_profile(&root, &profile) {
            Ok(st) => {
                let status = if st.available() {
                    "ready"
                } else if !st.initialized && !st.registered {
                    "uninitialized"
                } else {
                    "incomplete"
                };
                if args.json {
                    let report = StatusReport {
                        schema: SANDBOX_AGY_SCHEMA,
                        command: "status",
                        supported_platform: true,
                        status,
                        available: st.available(),
                        registered: st.registered,
                        initialized: st.initialized,
                        backup_exclusions: st.backup_exclusions,
                        login_store_present: st.login_store_present,
                        root: root.display().to_string(),
                        error: None,
                    };
                    return if write_json(&report) {
                        ExitCode::SUCCESS
                    } else {
                        write_failed()
                    };
                }
                let mut text = format!(
                    "status: {status}\navailable: {}\nregistered: {}\ninitialized: {}\nbackup_exclusions: {}\nlogin_store_present: {}\nroot: {}\n",
                    st.available(),
                    st.registered,
                    st.initialized,
                    st.backup_exclusions,
                    st.login_store_present,
                    root.display()
                );
                if !st.available() {
                    text.push_str(
                        "hint: run `vyane sandbox agy login` to initialize and sign in\n",
                    );
                }
                if write_text(&text) {
                    ExitCode::SUCCESS
                } else {
                    write_failed()
                }
            }
            Err(err) => {
                if args.json {
                    let report = StatusReport {
                        schema: SANDBOX_AGY_SCHEMA,
                        command: "status",
                        supported_platform: true,
                        status: "invalid",
                        available: false,
                        registered: false,
                        initialized: false,
                        backup_exclusions: false,
                        login_store_present: false,
                        root: root.display().to_string(),
                        error: Some(err.to_string()),
                    };
                    return if write_json(&report) {
                        ExitCode::from(1)
                    } else {
                        write_failed()
                    };
                }
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!(
                        "agy sandbox status check failed: {err}"
                    ))
                );
                ExitCode::from(1)
            }
        }
    }
}

fn run_doctor(args: SandboxAgyDoctorArgs) -> ExitCode {
    let (root, profile) = match resolve_root_and_profile(args.root.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return config_failure(&msg),
    };
    #[cfg(not(windows))]
    {
        let _ = (&root, &profile);
        emit_unsupported("doctor", args.json)
    }
    #[cfg(windows)]
    {
        let diag = match vyane_win_sandbox::diagnose_with_profile(&root, &profile) {
            Ok(diag) => diag,
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!("agy sandbox doctor failed: {err}"))
                );
                return ExitCode::from(1);
            }
        };
        let bin_probe = vyane_harness::probe_binary("agy");
        let mut issues = Vec::new();
        if let Some(err) = &diag.error {
            issues.push(format!("sandbox root integrity check failed: {err}"));
        } else if !diag.status.initialized {
            issues
                .push("sandbox root is not initialized; run `vyane sandbox agy login`".to_owned());
        } else {
            if !diag.status.registered {
                issues.push(
                    "AppContainer profile is not registered; run `vyane sandbox agy login`"
                        .to_owned(),
                );
            }
            if !diag.status.backup_exclusions {
                issues.push("missing or invalid .kopiaignore backup exclusions".to_owned());
            }
            if !diag.status.login_store_present {
                issues.push(
                    "login credential store not found; run `vyane sandbox agy login`".to_owned(),
                );
            }
            if diag.orphan_workdirs > 0 {
                issues.push(format!(
                    "{} stale workdir(s) found; run `vyane sandbox agy reap`",
                    diag.orphan_workdirs
                ));
            }
            if diag.token_leak_hits > 0 {
                issues.push(format!(
                    "detected {} potential token prefix match(es) in sandbox log or dump files",
                    diag.token_leak_hits
                ));
            }
        }
        if !bin_probe.available() {
            issues.push(format!(
                "agy executable on PATH is unavailable ({})",
                bin_probe.reason.as_str()
            ));
        }

        let has_violation = diag.error.is_some()
            || (diag.status.initialized && !diag.status.backup_exclusions)
            || diag.token_leak_hits > 0;
        let status = if has_violation {
            "unhealthy"
        } else if diag.status.available() {
            "ready"
        } else if !diag.status.initialized && !diag.status.registered {
            "uninitialized"
        } else {
            "incomplete"
        };
        let exit = if has_violation {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        };

        if args.json {
            let report = DoctorReport {
                schema: SANDBOX_AGY_SCHEMA,
                command: "doctor",
                supported_platform: true,
                status,
                available: diag.status.available(),
                registered: diag.status.registered,
                initialized: diag.status.initialized,
                sddl_valid: diag.sddl_valid,
                backup_exclusions: diag.status.backup_exclusions,
                login_store_present: diag.status.login_store_present,
                orphan_workdirs: diag.orphan_workdirs,
                token_leak_hits: diag.token_leak_hits,
                agy_binary_available: bin_probe.available(),
                agy_binary_reason: bin_probe.reason.as_str(),
                root: root.display().to_string(),
                issues,
            };
            return if write_json(&report) {
                exit
            } else {
                write_failed()
            };
        }

        let mut text = format!(
            "status: {status}\navailable: {}\nregistered: {}\ninitialized: {}\nsddl_valid: {}\nbackup_exclusions: {}\nlogin_store_present: {}\norphan_workdirs: {}\ntoken_leak_hits: {}\nagy_binary: {} ({})\nroot: {}\n",
            diag.status.available(),
            diag.status.registered,
            diag.status.initialized,
            diag.sddl_valid,
            diag.status.backup_exclusions,
            diag.status.login_store_present,
            diag.orphan_workdirs,
            diag.token_leak_hits,
            if bin_probe.available() {
                "available"
            } else {
                "unavailable"
            },
            bin_probe.reason.as_str(),
            root.display(),
        );
        for issue in &issues {
            text.push_str(&format!("issue: {issue}\n"));
        }
        if write_text(&text) {
            exit
        } else {
            write_failed()
        }
    }
}

async fn run_login(args: SandboxAgyLoginArgs) -> Result<ExitCode> {
    let (root, profile) = match resolve_root_and_profile(args.root.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return Ok(config_failure(&msg)),
    };
    let bin_raw = args.bin.as_deref().unwrap_or("agy").trim();
    if bin_raw.is_empty() {
        return Ok(config_failure("--bin must not be empty"));
    }
    #[cfg(not(windows))]
    {
        let _ = (&root, &profile, bin_raw);
        Ok(emit_unsupported("login", args.json))
    }
    #[cfg(windows)]
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use vyane_harness::BinaryProbeReason;

        let probe = vyane_harness::probe_binary(bin_raw);
        let exe = match probe.reason {
            BinaryProbeReason::Found => probe.path,
            BinaryProbeReason::ForwardingShim => probe.target,
            _ => None,
        };
        let Some(exe) = exe else {
            eprintln!(
                "{}",
                crate::output::format_error_line(&format!(
                    "agy executable {bin_raw:?} is unavailable ({})",
                    probe.reason.as_str()
                ))
            );
            return Ok(ExitCode::from(1));
        };

        if let Some(parent) = root.parent()
            && let Err(err) = ensure_parent_dir_nofollow(parent)
        {
            eprintln!(
                "{}",
                crate::output::format_error_line(&format!(
                    "cannot prepare sandbox parent directory: {err}"
                ))
            );
            return Ok(ExitCode::from(1));
        }

        let interrupted = Arc::new(AtomicBool::new(false));
        let signal_flag = Arc::clone(&interrupted);
        let signal_watcher = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                signal_flag.store(true, Ordering::Release);
            }
        });

        let root_for_task = root.clone();
        let profile_for_task = profile.clone();
        let wait_flag = Arc::clone(&interrupted);
        let login_result = tokio::task::spawn_blocking(move || -> io::Result<Option<u32>> {
            let mut child =
                vyane_win_sandbox::login_with_profile(&root_for_task, &exe, &profile_for_task)?;
            loop {
                if wait_flag.load(Ordering::Acquire) {
                    drop(child);
                    return Ok(None);
                }
                if let Some(code) = child.wait_timeout(Duration::from_millis(40))? {
                    return Ok(Some(code));
                }
            }
        })
        .await?;
        signal_watcher.abort();

        let code = match login_result {
            Ok(Some(code)) => code,
            Ok(None) => return Ok(ExitCode::from(130)),
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!("agy sandbox login failed: {err}"))
                );
                return Ok(ExitCode::from(1));
            }
        };

        let st = match vyane_win_sandbox::status_with_profile(&root, &profile) {
            Ok(st) => st,
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!(
                        "post-login sandbox inspection failed: {err}"
                    ))
                );
                return Ok(ExitCode::from(1));
            }
        };

        let status = if code == 0 && st.available() {
            "ready"
        } else if code == 0 {
            "incomplete"
        } else {
            "failed"
        };
        let exit = if code == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };

        if args.json {
            let report = LoginReport {
                schema: SANDBOX_AGY_SCHEMA,
                command: "login",
                supported_platform: true,
                status,
                exit_code: code,
                available: st.available(),
                registered: st.registered,
                initialized: st.initialized,
                backup_exclusions: st.backup_exclusions,
                login_store_present: st.login_store_present,
                root: root.display().to_string(),
            };
            return Ok(if write_json(&report) {
                exit
            } else {
                write_failed()
            });
        }

        let text = format!(
            "status: {status}\nexit_code: {code}\navailable: {}\nregistered: {}\ninitialized: {}\nlogin_store_present: {}\nroot: {}\n",
            st.available(),
            st.registered,
            st.initialized,
            st.login_store_present,
            root.display()
        );
        Ok(if write_text(&text) {
            exit
        } else {
            write_failed()
        })
    }
}

fn run_reap(args: SandboxAgyReapArgs) -> ExitCode {
    let (root, profile) = match resolve_root_and_profile(args.root.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return config_failure(&msg),
    };
    #[cfg(not(windows))]
    {
        let _ = (&root, &profile);
        emit_unsupported("reap", args.json)
    }
    #[cfg(windows)]
    {
        match vyane_win_sandbox::reap_stale_sandboxes_with_profile(&root, &profile) {
            Ok(reaped) => {
                if args.json {
                    let report = ReapReport {
                        schema: SANDBOX_AGY_SCHEMA,
                        command: "reap",
                        supported_platform: true,
                        status: "ok",
                        reaped_workdirs: reaped,
                        root: root.display().to_string(),
                    };
                    return if write_json(&report) {
                        ExitCode::SUCCESS
                    } else {
                        write_failed()
                    };
                }
                let text = format!("reaped_workdirs: {reaped}\nroot: {}\n", root.display());
                if write_text(&text) {
                    ExitCode::SUCCESS
                } else {
                    write_failed()
                }
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!("agy sandbox reap failed: {err}"))
                );
                ExitCode::from(1)
            }
        }
    }
}

fn run_uninstall(args: SandboxAgyUninstallArgs) -> ExitCode {
    let (root, profile) = match resolve_root_and_profile(args.root.as_deref()) {
        Ok(pair) => pair,
        Err(msg) => return config_failure(&msg),
    };
    #[cfg(not(windows))]
    {
        let _ = (&root, &profile);
        emit_unsupported("uninstall", args.json)
    }
    #[cfg(windows)]
    {
        match vyane_win_sandbox::uninstall_with_profile(&root, &profile) {
            Ok(outcome) => {
                if args.json {
                    let report = UninstallReport {
                        schema: SANDBOX_AGY_SCHEMA,
                        command: "uninstall",
                        supported_platform: true,
                        status: "ok",
                        profile_deleted: outcome.profile_deleted,
                        root_removed: outcome.root_removed,
                        registered: false,
                        root_exists: false,
                        root: root.display().to_string(),
                        error: None,
                    };
                    return if write_json(&report) {
                        ExitCode::SUCCESS
                    } else {
                        write_failed()
                    };
                }
                let text = format!(
                    "status: ok\nprofile_deleted: {}\nroot_removed: {}\nroot: {}\n",
                    outcome.profile_deleted,
                    outcome.root_removed,
                    root.display()
                );
                if write_text(&text) {
                    ExitCode::SUCCESS
                } else {
                    write_failed()
                }
            }
            Err(err) => {
                if args.json {
                    let registered = vyane_win_sandbox::status_with_profile(&root, &profile)
                        .map(|s| s.registered)
                        .unwrap_or(false);
                    let report = UninstallReport {
                        schema: SANDBOX_AGY_SCHEMA,
                        command: "uninstall",
                        supported_platform: true,
                        status: "error",
                        profile_deleted: false,
                        root_removed: false,
                        registered,
                        root_exists: root.exists(),
                        root: root.display().to_string(),
                        error: Some(err.to_string()),
                    };
                    return if write_json(&report) {
                        ExitCode::from(1)
                    } else {
                        write_failed()
                    };
                }
                eprintln!(
                    "{}",
                    crate::output::format_error_line(&format!(
                        "agy sandbox uninstall refused: {err}"
                    ))
                );
                ExitCode::from(1)
            }
        }
    }
}

#[cfg(windows)]
fn ensure_parent_dir_nofollow(parent: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut ancestors: Vec<&Path> = parent.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors {
        if dir.as_os_str().is_empty() {
            continue;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
                    return Err(io::Error::other(
                        "refusing to traverse symlink or junction ancestor",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::create_dir(dir)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn write_json(value: &impl Serialize) -> bool {
    let mut bytes = match serde_json::to_vec_pretty(value) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    bytes.push(b'\n');
    write_stdout(&bytes)
}

#[cfg(windows)]
fn write_text(text: &str) -> bool {
    write_stdout(text.as_bytes())
}

fn write_stdout(bytes: &[u8]) -> bool {
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes).is_ok() && stdout.flush().is_ok()
}

fn write_failed() -> ExitCode {
    let _ = writeln!(io::stderr(), "sandbox report could not be written");
    ExitCode::from(2)
}
