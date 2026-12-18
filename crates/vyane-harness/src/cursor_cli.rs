//! [`Harness`] for the **Cursor CLI**, one print-mode JSON round.
//!
//! The headless CLI entry point is `cursor-agent`: print flags are arguments
//! of that command, with no `agent` subcommand. On Windows the `cursor`
//! command launches the desktop editor, and Cursor installs `cursor-agent.cmd`
//! (and `agent.cmd`) as a batch + PowerShell launcher around a versioned
//! `node.exe` + `index.js` bundle rather than a standalone native executable.
//! On Windows this adapter resolves that known launcher template directly to
//! the bundled `node.exe` with `<index.js>` prepended before the adapter flags
//! and `CURSOR_INVOKED_AS` injected through [`vyane_core::EnvPolicy`],
//! avoiding `cmd.exe` and `powershell.exe`. On POSIX `cursor-agent` is invoked
//! directly.
//!
//! Command shape for [`Sandbox::ReadOnly`]:
//!
//! ```text
//! cursor-agent -p --output-format json [--model M] --mode ask
//!               [--workspace <workdir>] [--resume <session-id>] -- <prompt>
//! ```
//!
//! Command shape for [`Sandbox::Full`]:
//!
//! ```text
//! cursor-agent -p --output-format json [--model M]
//!               --sandbox disabled --force
//!               [--workspace <workdir>] [--resume <session-id>] -- <prompt>
//! ```
//!
//! * `-p` / `--print` with `--output-format json` emits one JSON object and
//!   exits. [`Harness::run`] reads that object only. It does not invoke the
//!   `acp` subcommand.
//! * [`Harness::run_stream`] passes `--output-format stream-json` instead
//!   (without `--stream-partial-output`) and maps each line through
//!   `agent_stream`: thinking deltas, assistant text, tool starts and tool
//!   results. The final answer and session id come from the last `result`
//!   line, read with the same rules as the one-round document; its `usage`
//!   object is kept. The CLI has no permission-request event in print mode.
//! * The prompt is one positional argument after `--`, so task text that
//!   starts with `-` cannot be parsed as a CLI flag. When the working
//!   directory has project instructions, a bounded `AGENTS.md` preamble is
//!   prepended to that same argument. No qualifying file leaves the prompt
//!   unchanged.
//! * [`Sandbox::ReadOnly`] passes `--mode ask` and does not pass `--force` or
//!   `--sandbox`. Ask mode is the read-only switch for this one-shot. It does
//!   not mean the vendor binary ignores a global `cli-config.json`
//!   `approvalMode`, project `.cursor/cli.json` allow rules, or a trust
//!   decision already saved for the workspace.
//! * `--trust` is never emitted by pure argv construction (`build_argv` /
//!   `build_stream_argv`), on POSIX, when no workspace directory is given, or
//!   for arbitrary `--workdir` / ACP `cwd` directories that carry no explicit
//!   authorization. On Windows, when an explicit `job.workdir` is supplied,
//!   this adapter pins and validates that directory via
//!   [`vyane_core::securefile::pin_workspace_directory`] (rejecting
//!   name-surrogate/untagged reparse points, hardlinks, hidden/system/device
//!   leaves, remote/UNC locations, and non-Unicode lone-surrogate paths),
//!   keeps the pin held across spawn, converts `--workspace` losslessly so it
//!   matches the pinned ordinary path exactly, and passes `--trust` **only**
//!   when the caller explicitly attached a matching identity-bound
//!   [`vyane_core::securefile::TrustedWorkspaceGrant`] via
//!   [`CursorCliHarness::with_trusted_workspace`]. Without that explicit
//!   grant, `--trust` stays omitted and the user's own Cursor trust policy
//!   applies.
//! * [`Sandbox::Write`] is refused with [`ErrorKind::Unsupported`] before any
//!   pinning or process spawn. Documented print mode can still apply global
//!   `approvalMode`, project allow rules, and trusted-workspace hooks, and
//!   this adapter has no write flag that isolates them.
//! * [`Sandbox::Full`] is the explicit unrestricted print: `--sandbox disabled
//!   --force`, and never `--mode`. `--force` is the documented switch for
//!   running actions that would otherwise need approval. Deny rules and team
//!   policy can still reject it; they cannot grant a wider sandbox than
//!   `Full`.
//! * `--resume <id>` continues a native session from `job.resume`.
//! * `CURSOR_API_KEY` and `CURSOR_API_ENDPOINT` are removed after the child
//!   environment is materialized. Removal wins over a full parent inherit, an
//!   allow entry, an inject entry, and endpoint auth, including a different
//!   case of the same name. The CLI then uses the local subscription login.
//!   A non-empty endpoint base URL is refused before spawn. Endpoint auth
//!   is not copied into the child.
//! * `--model` is passed only when the job's model id is non-empty. Reasoning
//!   effort and other [`vyane_core::GenParams`] fields are not rewritten into
//!   the model id or into extra flags; this CLI's documented one-round JSON
//!   surface has no separate effort flag.
//! * Both formats read optional camelCase token counts from the terminal
//!   `result` object's `usage`. Both input and output counts must be valid
//!   for [`HarnessOutcome::usage`] to be present; missing totals are not zero.
//!   Cursor CLI counts uncached input separately from cache reads and writes.
//!   Normalize all three into total input, with cache reads as a subset.
//!
//! This type is not selected by the service assembler. Profiles and routing
//! keep the Claude Code and Codex CLI support matrix. Auto, failover, and
//! broadcast do not gain a Cursor default pool from this adapter.

use std::collections::BTreeMap;
use std::path::Path;

use async_trait::async_trait;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use vyane_core::Usage;
use vyane_core::error::{ErrorKind, Result, VyaneError};
use vyane_core::target::{Endpoint, HarnessKind, Sandbox};
use vyane_core::traits::{Harness, HarnessJob, HarnessOutcome, HarnessStreamEvent};

use crate::spawn::{
    RunControl, RunResult, Termination, env_key_list, materialize_env, parent_env_snapshot,
    run_capture_with_pinned, run_stream_capture_with_pinned,
};

/// Metered key. Removed from the child so the local subscription login is used.
const ENV_API_KEY: &str = "CURSOR_API_KEY";

/// Metered endpoint. Removed from the child with [`ENV_API_KEY`].
const ENV_API_ENDPOINT: &str = "CURSOR_API_ENDPOINT";

/// Names removed after environment materialization. Comparison is
/// case-insensitive because Windows environment names are.
const SUBSCRIPTION_ENV_REMOVALS: &[&str] = &[ENV_API_KEY, ENV_API_ENDPOINT];

/// Default Cursor Agent CLI entry point, resolved through `PATH` at spawn.
///
/// Print flags are arguments of this command (there is no `agent` subcommand).
/// On Windows `cursor` launches the desktop editor while `cursor-agent`
/// resolves to Cursor's `cursor-agent.cmd` launcher around its bundled
/// `node.exe` and `index.js`.
const BIN: &str = "cursor-agent";

/// Stable [`HarnessKind::Other`] token for this adapter.
const KIND: &str = "cursor-cli";

#[derive(Debug)]
struct PreparedExecution {
    program: String,
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    #[cfg(windows)]
    pinned_workspace: Option<vyane_core::securefile::PinnedWorkspace>,
}

/// `Harness` adapter for one Cursor CLI JSON round.
#[derive(Debug, Clone)]
pub struct CursorCliHarness {
    bin: String,
    parent_env: Option<Vec<(String, String)>>,
    trusted_workspaces: Vec<vyane_core::securefile::TrustedWorkspaceGrant>,
}

impl CursorCliHarness {
    pub fn new() -> Self {
        Self {
            bin: BIN.into(),
            parent_env: None,
            trusted_workspaces: Vec::new(),
        }
    }

    /// Construct a harness with an explicit binary path or name.
    ///
    /// Tests use this with a fake executable. Production callers normally use
    /// [`Self::new`] and resolve `cursor-agent` through `PATH`.
    pub fn with_binary(bin: impl Into<String>) -> Self {
        Self {
            bin: bin.into(),
            parent_env: None,
            trusted_workspaces: Vec::new(),
        }
    }

    /// Explicitly authorize one identity-bound Windows workspace to receive
    /// `--trust` when `job.workdir` pins to that exact directory object.
    ///
    /// Without a matching grant, `--trust` is never passed.
    #[must_use]
    pub fn with_trusted_workspace(
        mut self,
        grant: vyane_core::securefile::TrustedWorkspaceGrant,
    ) -> Self {
        self.trusted_workspaces.push(grant);
        self
    }

    #[doc(hidden)]
    pub fn with_binary_and_parent_env_for_tests(
        bin: impl Into<String>,
        parent_env: Vec<(String, String)>,
    ) -> Self {
        Self {
            bin: bin.into(),
            parent_env: Some(parent_env),
            trusted_workspaces: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn workspace_is_explicitly_trusted(
        &self,
        pinned: &vyane_core::securefile::PinnedWorkspace,
    ) -> bool {
        self.trusted_workspaces
            .iter()
            .any(|grant| grant.matches_pinned(pinned))
    }

    #[cfg(any(not(windows), test))]
    fn build_env(&self, job: &HarnessJob) -> Result<BTreeMap<String, String>> {
        let parent_env = self.parent_env.clone().unwrap_or_else(parent_env_snapshot);
        self.build_env_from_parent(job, parent_env, &[])
    }

    fn build_env_from_parent(
        &self,
        job: &HarnessJob,
        parent_env: Vec<(String, String)>,
        launcher_env: &[(String, String)],
    ) -> Result<BTreeMap<String, String>> {
        job.env.validate_for_platform(cfg!(windows))?;
        let mut policy = job.env.clone();
        for (key, value) in launcher_env {
            if cfg!(windows) {
                policy
                    .inject
                    .retain(|existing, _| !existing.eq_ignore_ascii_case(key));
            }
            policy = policy.inject(key.clone(), value.clone());
        }
        let mut env = materialize_env(&policy, parent_env)?;
        strip_subscription_overrides(&mut env);
        Ok(env)
    }

    #[cfg(not(windows))]
    fn prepare_execution_for_format(
        &self,
        job: &HarnessJob,
        format: &str,
    ) -> Result<PreparedExecution> {
        let argv = build_argv_with_format(job, format, None, false)?;
        let env = self.build_env(job)?;
        Ok(PreparedExecution {
            program: self.bin.clone(),
            argv,
            env,
        })
    }

    #[cfg(windows)]
    fn prepare_execution_for_format(
        &self,
        job: &HarnessJob,
        format: &str,
    ) -> Result<PreparedExecution> {
        // Validate sandbox and endpoint policy before pinning or resolving the
        // launcher so refused jobs touch nothing on disk.
        let _ = sandbox_args(job.sandbox)?;
        reject_custom_endpoint(job.endpoint.as_ref())?;

        let pinned_workspace = match job.workdir.as_deref() {
            Some(dir) if !dir.as_os_str().is_empty() => {
                // Fail closed on non-Unicode / lone-surrogate input paths
                // before any lossy formatting can happen.
                let _ = lossless_workspace_arg(dir)?;
                let pinned = vyane_core::securefile::pin_workspace_directory(dir).map_err(
                    |err| {
                        VyaneError::new(
                            ErrorKind::Unsupported,
                            format!(
                                "cursor-cli refuses unverified or unpinnable Windows workspace: {err}"
                            ),
                        )
                    },
                )?;
                pinned.verify().map_err(|err| {
                    VyaneError::new(
                        ErrorKind::Unsupported,
                        format!("cursor-cli workspace pin verification failed: {err}"),
                    )
                })?;
                Some(pinned)
            }
            _ => None,
        };

        let trust_workspace = pinned_workspace
            .as_ref()
            .is_some_and(|pinned| self.workspace_is_explicitly_trusted(pinned));
        let argv = build_argv_with_format(
            job,
            format,
            pinned_workspace
                .as_ref()
                .map(vyane_core::securefile::PinnedWorkspace::ordinary_path),
            trust_workspace,
        )?;

        let (parent_env, search_path) = match &self.parent_env {
            Some(entries) => {
                let path = entries
                    .iter()
                    .rev()
                    .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
                    .map(|(_, value)| std::ffi::OsString::from(value))
                    .unwrap_or_default();
                (entries.clone(), Some(path))
            }
            None => (parent_env_snapshot(), std::env::var_os("PATH")),
        };

        let mut full_argv = Vec::with_capacity(1 + argv.len());
        full_argv.push(self.bin.clone());
        full_argv.extend(argv.iter().cloned());
        let plan =
            vyane_core::binaries::resolve_launch_with_path(&full_argv, search_path.as_deref())
                .map_err(|err| VyaneError::new(ErrorKind::Unsupported, err.to_string()))?;

        if std::path::Path::new(&plan.program)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
        {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                format!(
                    "refusing to run unverified Windows batch wrapper {:?} for cursor-cli",
                    plan.program
                ),
            ));
        }

        validate_launch_plan_args(
            &plan.args,
            &argv,
            pinned_workspace
                .as_ref()
                .map(vyane_core::securefile::PinnedWorkspace::ordinary_path),
            trust_workspace,
        )?;

        let env = self.build_env_from_parent(job, parent_env, &plan.env)?;
        Ok(PreparedExecution {
            program: plan.program,
            argv: plan.args,
            env,
            pinned_workspace,
        })
    }

    fn classify_result(&self, result: RunResult) -> Result<HarnessOutcome> {
        self.classify(result, false)
    }

    /// Classify a run. In stream mode stdout holds many event lines; only the
    /// last `result` line is the one-round document.
    fn classify(&self, result: RunResult, stream: bool) -> Result<HarnessOutcome> {
        match result.termination {
            Termination::Cancelled => Err(VyaneError::cancelled()),
            Termination::TimedOut => Err(VyaneError::new(
                ErrorKind::Timeout,
                "cursor-cli harness timed out",
            )),
            Termination::Exited(code) => {
                if code == 0 {
                    let document = if stream {
                        crate::agent_stream::last_result_line(&result.stdout).unwrap_or_default()
                    } else {
                        result.stdout.as_str()
                    };
                    let parsed = parse_cursor_json(document);
                    if parsed.is_error {
                        let subtype = match parsed.subtype.as_deref() {
                            Some(subtype) => format!(" ({subtype})"),
                            None => String::new(),
                        };
                        return Err(VyaneError::new(
                            ErrorKind::HarnessFailed,
                            format!(
                                "cursor-cli returned error envelope{subtype}: {}",
                                bound_text(&parsed.text)
                            ),
                        ));
                    }
                    Ok(HarnessOutcome {
                        text: parsed.text,
                        native_session_id: parsed.native_session_id,
                        usage: parsed.usage,
                        model: None,
                        exit_code: code,
                        duration: result.duration,
                    })
                } else {
                    Err(VyaneError::new(
                        ErrorKind::HarnessFailed,
                        format!(
                            "cursor-cli exited with code {code}: {}",
                            stderr_tail(&result.stderr)
                        ),
                    ))
                }
            }
        }
    }
}

impl Default for CursorCliHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// Refuse [`Sandbox::Write`] before spawn.
///
/// [`Sandbox::ReadOnly`] is `--mode ask`. [`Sandbox::Full`] is
/// `--sandbox disabled --force`. Write has no flag in this adapter that
/// isolates global `approvalMode`, project allow rules, and trusted-workspace
/// hooks.
fn sandbox_args(sandbox: Sandbox) -> Result<Vec<String>> {
    match sandbox {
        Sandbox::ReadOnly => Ok(vec!["--mode".into(), "ask".into()]),
        Sandbox::Full => Ok(vec![
            "--sandbox".into(),
            "disabled".into(),
            "--force".into(),
        ]),
        Sandbox::Write => Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli refuses to spawn for sandbox write: documented print mode can still apply global cli-config.json approvalMode, project .cursor/cli.json allow rules, and trusted-workspace hooks, and this adapter has no write flag that isolates them",
        )),
    }
}

/// A base URL override would retarget the CLI. That override is not part of
/// the verified public auth surface, so the run stops before spawn. Empty and
/// whitespace-only values are not overrides.
fn reject_custom_endpoint(endpoint: Option<&Endpoint>) -> Result<()> {
    if endpoint.is_some_and(Endpoint::has_base_url_override) {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli refuses to spawn because a custom endpoint base URL is not a verified override",
        ));
    }
    Ok(())
}

/// Drop metered Cursor login overrides after [`materialize_env`].
///
/// Matching ignores ASCII case so a Windows environment cannot keep the same
/// variable under a different spelling. Endpoint auth is not inserted before
/// this pass, and a name that arrived through inherit, allow, or inject is
/// removed here.
fn strip_subscription_overrides(env: &mut BTreeMap<String, String>) {
    env.retain(|key, _| {
        !SUBSCRIPTION_ENV_REMOVALS
            .iter()
            .any(|blocked| key.eq_ignore_ascii_case(blocked))
    });
}

/// Construct the Cursor CLI argv (excluding the program name) for one JSON round.
///
/// Returns [`ErrorKind::Unsupported`] for [`Sandbox::Write`] or a custom
/// endpoint. Callers must not spawn after that error. The program name is
/// [`BIN`], not an `agent` subcommand in this vector.
/// Convert a workspace path to UTF-8 without lossy replacement.
///
/// Paths containing unpaired UTF-16 surrogates (Windows) or non-UTF-8 bytes
/// (Unix) would silently rewrite to `U+FFFD` under `Path::display()` and could
/// drift to a different directory on disk. Refuse them fail-closed.
fn lossless_workspace_arg(dir: &Path) -> Result<String> {
    let text = dir.to_str().ok_or_else(|| {
        VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli refuses workspace path that cannot be represented losslessly as UTF-8",
        )
    })?;
    if Path::new(text) != dir {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli workspace path failed lossless round-trip check",
        ));
    }
    Ok(text.to_owned())
}

#[cfg(any(windows, test))]
fn launcher_prefix_violation(prefix: &[String]) -> Option<&'static str> {
    for arg in prefix {
        if arg == "--" {
            return Some("launcher prefix must not contain end-of-options separator `--`");
        }
        let lower = arg.to_ascii_lowercase();
        let name = lower.split('=').next().unwrap_or(lower.as_str());
        match name {
            "--trust" => return Some("launcher prefix must not inject `--trust`"),
            "--workspace" => return Some("launcher prefix must not inject `--workspace`"),
            "--add-dir" => return Some("launcher prefix must not inject `--add-dir`"),
            "--plugin-dir" => return Some("launcher prefix must not inject `--plugin-dir`"),
            "--worktree" | "--worktree-base" | "--skip-worktree-setup" => {
                return Some("launcher prefix must not inject worktree flags");
            }
            "--force" | "--yolo" | "--approve-mcps" | "--sandbox" | "--auto-review" => {
                return Some("launcher prefix must not inject permission or sandbox flags");
            }
            "--mode" | "--plan" => return Some("launcher prefix must not inject mode flags"),
            _ => {}
        }
        if let Some(short) = arg.strip_prefix('-')
            && !short.starts_with('-')
            && !short.is_empty()
        {
            let cluster = short.split('=').next().unwrap_or(short);
            if cluster.contains('w') {
                return Some("launcher prefix must not inject `-w` worktree flag");
            }
            if cluster.contains('f') {
                return Some("launcher prefix must not inject `-f` force flag");
            }
        }
    }
    None
}

#[cfg(any(windows, test))]
fn validate_launch_plan_args(
    plan_args: &[String],
    adapter_argv: &[String],
    pinned_workspace: Option<&Path>,
    trust_workspace: bool,
) -> Result<()> {
    let Some(prefix) = plan_args.strip_suffix(adapter_argv) else {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli launcher altered adapter argument suffix",
        ));
    };

    if let Some(reason) = launcher_prefix_violation(prefix) {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            format!("refusing cursor-cli launcher with forbidden prefix argument: {reason}"),
        ));
    }

    if adapter_argv.len() < 2 || adapter_argv[adapter_argv.len() - 2] != "--" {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli adapter argv missing prompt separator `--`",
        ));
    }

    // Re-verify the post-merge trust and workspace invariants on the exact
    // argv slice passed to the child process before `-- <prompt>`.
    let adapter_flags = &adapter_argv[..adapter_argv.len() - 2];
    let mut trust_count = 0usize;
    let mut workspace_values: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < adapter_flags.len() {
        let arg = adapter_flags[i].as_str();
        let lower = arg.to_ascii_lowercase();
        let name = lower.split('=').next().unwrap_or(lower.as_str());
        match name {
            "--trust" => {
                trust_count += 1;
                i += 1;
            }
            "--workspace" => {
                if arg.contains('=') {
                    return Err(VyaneError::new(
                        ErrorKind::Unsupported,
                        "cursor-cli unexpected inline --workspace= flag",
                    ));
                }
                let Some(value) = adapter_flags.get(i + 1) else {
                    return Err(VyaneError::new(
                        ErrorKind::Unsupported,
                        "cursor-cli --workspace flag missing value",
                    ));
                };
                workspace_values.push(value.as_str());
                i += 2;
            }
            "--output-format" | "--model" | "--mode" | "--sandbox" | "--resume" => {
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    let expected_trust = usize::from(trust_workspace && pinned_workspace.is_some());
    if trust_count != expected_trust {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "cursor-cli final argv trust state diverged from explicit workspace grant",
        ));
    }

    match pinned_workspace {
        Some(pinned) => {
            if workspace_values.len() != 1 || Path::new(workspace_values[0]) != pinned {
                return Err(VyaneError::new(
                    ErrorKind::Unsupported,
                    "cursor-cli workspace argument drifted from pinned directory identity",
                ));
            }
        }
        None => {
            if !workspace_values.is_empty() {
                return Err(VyaneError::new(
                    ErrorKind::Unsupported,
                    "cursor-cli unexpected --workspace flag without pinned workspace",
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) fn build_argv(job: &HarnessJob) -> Result<Vec<String>> {
    build_argv_with_format(job, "json", None, false)
}

/// [`build_argv`] for [`Harness::run_stream`]: the same flags with
/// `--output-format stream-json`.
#[cfg(test)]
pub(crate) fn build_stream_argv(job: &HarnessJob) -> Result<Vec<String>> {
    build_argv_with_format(job, "stream-json", None, false)
}

fn build_argv_with_format(
    job: &HarnessJob,
    format: &str,
    verified_workspace: Option<&Path>,
    explicit_trust_authorized: bool,
) -> Result<Vec<String>> {
    let mode_args = sandbox_args(job.sandbox)?;
    reject_custom_endpoint(job.endpoint.as_ref())?;

    let mut args = vec![
        "-p".to_string(),
        "--output-format".to_string(),
        format.to_string(),
    ];

    if !job.model.as_str().is_empty() {
        args.push("--model".into());
        args.push(job.model.as_str().to_string());
    }

    args.extend(mode_args);

    let effective_workdir = verified_workspace.or(job.workdir.as_deref());
    if let Some(dir) = effective_workdir
        && !dir.as_os_str().is_empty()
    {
        let text = lossless_workspace_arg(dir)?;
        args.push("--workspace".into());
        args.push(text);
        if explicit_trust_authorized && verified_workspace.is_some() {
            args.push("--trust".into());
        }
    }

    if let Some(id) = &job.resume
        && !id.is_empty()
    {
        args.push("--resume".into());
        args.push(id.clone());
    }

    args.push("--".into());
    args.push(crate::agents_md::compose_prompt_with_agents_md(
        &job.prompt,
        effective_workdir,
    ));
    Ok(args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    text: String,
    native_session_id: Option<String>,
    usage: Option<vyane_core::Usage>,
    is_error: bool,
    subtype: Option<String>,
}

/// Parse one Cursor CLI `--output-format json` document.
///
/// The document is a single JSON object. `result` is the answer text and must
/// be a string (an empty string is a present answer). `session_id` is kept
/// when it is a non-empty string. `duration_ms`, `duration_api_ms`,
/// and `request_id` are ignored. Optional usage follows the stream format.
///
/// A zero exit is not terminal evidence by itself. Malformed output, a
/// non-object document, a non-`result` type, or an object without a string
/// `result` is a typed `missing_result` error. The stdout body is not copied
/// into that error.
fn parse_cursor_json(stdout: &str) -> Parsed {
    let root: Value = match serde_json::from_str(stdout.trim()) {
        Ok(value) => value,
        Err(_) => return missing("one-round output was not valid JSON"),
    };
    let Some(obj) = root.as_object() else {
        return missing("one-round output was not a JSON object");
    };

    match obj.get("type") {
        Some(kind) => match kind.as_str() {
            Some("result") => {}
            Some(_) => return missing("one-round output type was not result"),
            None => return missing("one-round output type was not a string"),
        },
        None => return missing("one-round output type was absent"),
    }

    let Some(text) = obj.get("result").and_then(Value::as_str) else {
        return missing("one-round output had no string result field");
    };

    let is_error_flag = match obj.get("is_error") {
        None => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => return missing("one-round is_error field was not a boolean"),
    };
    let subtype = match obj.get("subtype") {
        None => None,
        Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
        Some(Value::String(_)) => None,
        Some(_) => return missing("one-round subtype field was not a string"),
    };
    let subtype_failed = subtype.as_deref().is_some_and(|value| value != "success");

    Parsed {
        text: text.to_string(),
        native_session_id: nonempty_string(obj.get("session_id")),
        usage: parse_cursor_usage(&root),
        is_error: is_error_flag || subtype_failed,
        subtype,
    }
}

/// Cursor CLI (not the Cursor SDK) reports three disjoint input counts.
/// Normalize them here so priced cache reads replace part of the total;
/// cache writes use the existing ordinary input rate. Invalid reported
/// cache counts or an unrepresentable total leave usage unknown.
fn parse_cursor_usage(root: &Value) -> Option<Usage> {
    let mut usage = crate::agent_stream::result_usage_from_value(
        root,
        crate::agent_stream::UsageTotals::RequireBoth,
    )?;
    let counts = root.get("usage")?.as_object()?;
    let cache_count = |key| match counts.get(key) {
        None | Some(Value::Null) => Some(0),
        Some(value) => value.as_u64(),
    };
    usage.input_tokens = usage
        .input_tokens
        .checked_add(cache_count("cacheReadTokens")?)?
        .checked_add(cache_count("cacheWriteTokens")?)?;
    Some(usage)
}

fn nonempty_string(value: Option<&Value>) -> Option<String> {
    match value.and_then(Value::as_str) {
        Some(text) if !text.is_empty() => Some(text.to_string()),
        _ => None,
    }
}

fn missing(detail: &'static str) -> Parsed {
    Parsed {
        text: format!("cursor-cli output ended without a one-round JSON result: {detail}"),
        native_session_id: None,
        usage: None,
        is_error: true,
        subtype: Some("missing_result".to_string()),
    }
}

fn bound_text(text: &str) -> String {
    const LIMIT: usize = 200;
    if text.chars().count() <= LIMIT {
        return text.to_string();
    }
    let tail: String = text
        .chars()
        .rev()
        .take(LIMIT)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    format!("...{tail}")
}

/// Last ~200 chars of stderr, single-lined, for an error message.
fn stderr_tail(stderr: &str) -> String {
    let flattened = stderr.trim().replace('\n', " ");
    bound_text(&flattened)
}

#[async_trait]
impl Harness for CursorCliHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Other(KIND.into())
    }

    async fn available(&self) -> bool {
        crate::probe::binary_available_with_parent_env(&self.bin, self.parent_env.as_deref(), true)
            .await
    }

    async fn run(&self, job: HarnessJob, cancel: CancellationToken) -> Result<HarnessOutcome> {
        let prepared = self.prepare_execution_for_format(&job, "json")?;
        #[cfg(windows)]
        let cwd = if let Some(pinned) = prepared.pinned_workspace.as_ref() {
            pinned.verify().map_err(|err| {
                VyaneError::new(
                    ErrorKind::Unsupported,
                    format!("cursor-cli workspace pin changed before spawn: {err}"),
                )
            })?;
            Some(pinned.ordinary_path())
        } else {
            job.workdir.as_deref()
        };
        #[cfg(not(windows))]
        let cwd = job.workdir.as_deref();

        tracing::debug!(
            harness = KIND,
            argc = prepared.argv.len(),
            env_keys = %env_key_list(&prepared.env),
            "spawning cursor-cli harness"
        );

        let result = run_capture_with_pinned(
            &prepared.program,
            &prepared.argv,
            cwd,
            None,
            &prepared.env,
            RunControl::new(cancel, job.timeout, job.harness_lifecycle_reporter.clone()),
        )
        .await?;

        self.classify_result(result)
    }

    async fn run_stream(
        &self,
        job: HarnessJob,
        cancel: CancellationToken,
        on_event: Box<dyn FnMut(HarnessStreamEvent) + Send + Sync>,
    ) -> Result<HarnessOutcome> {
        let prepared = self.prepare_execution_for_format(&job, "stream-json")?;
        #[cfg(windows)]
        let cwd = if let Some(pinned) = prepared.pinned_workspace.as_ref() {
            pinned.verify().map_err(|err| {
                VyaneError::new(
                    ErrorKind::Unsupported,
                    format!("cursor-cli workspace pin changed before spawn: {err}"),
                )
            })?;
            Some(pinned.ordinary_path())
        } else {
            job.workdir.as_deref()
        };
        #[cfg(not(windows))]
        let cwd = job.workdir.as_deref();

        tracing::debug!(
            harness = KIND,
            mode = "stream",
            argc = prepared.argv.len(),
            env_keys = %env_key_list(&prepared.env),
            "spawning cursor-cli harness (streaming)"
        );

        let mut on_event = on_event;
        let result = run_stream_capture_with_pinned(
            &prepared.program,
            &prepared.argv,
            cwd,
            None,
            &prepared.env,
            RunControl::new(cancel, job.timeout, job.harness_lifecycle_reporter.clone()),
            Box::new(move |line: &str| {
                for event in crate::agent_stream::parse_line(line) {
                    on_event(event);
                }
            }),
        )
        .await?;

        self.classify(result, true)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use vyane_core::env::{EnvPolicy, InheritMode};
    use vyane_core::target::{AuthMaterial, AuthStyle, ModelId, Protocol, Secret};
    use vyane_core::task::{Effort, GenParams};

    fn job(prompt: &str) -> HarnessJob {
        HarnessJob {
            prompt: prompt.into(),
            model: ModelId::new(""),
            protocol: Protocol::OpenaiResponses,
            endpoint: None,
            params: GenParams::default(),
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            resume: None,
            env: EnvPolicy::scrubbed(),
            timeout: None,
            harness_lifecycle_reporter: None,
        }
    }

    fn flags_before_prompt(args: &[String]) -> &[String] {
        let end = args.iter().rposition(|arg| arg == "--").unwrap();
        &args[..end]
    }

    fn full_job(prompt: &str) -> HarnessJob {
        let mut sample = job(prompt);
        sample.sandbox = Sandbox::Full;
        sample
    }

    #[test]
    fn write_sandbox_is_rejected_before_argv() {
        let mut sample = job("hello");
        sample.sandbox = Sandbox::Write;
        sample.endpoint = Some(Endpoint {
            base_url: "https://endpoint.example".into(),
            auth: Some(AuthMaterial {
                style: AuthStyle::Bearer,
                secret: Secret::new("must-not-matter"),
            }),
        });
        let err = build_argv(&sample).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
        assert!(err.message.contains("refuses to spawn"), "{}", err.message);
        assert!(err.message.contains("write"), "{}", err.message);
        assert!(!err.message.contains("must-not-matter"));
        assert!(!err.message.contains("--trust"));
        assert!(!err.message.contains("--mode"));
    }

    #[test]
    fn readonly_argv_uses_ask_mode_without_force_sandbox_or_trust() {
        let mut sample = job("--mode");
        sample.sandbox = Sandbox::ReadOnly;
        sample.model = ModelId::new("grok-4.7");
        sample.workdir = Some("/work/tree".into());
        sample.resume = Some("cursor-session".into());
        sample.endpoint = Some(Endpoint {
            base_url: String::new(),
            auth: Some(AuthMaterial {
                style: AuthStyle::XApiKey,
                secret: Secret::new("must-not-matter"),
            }),
        });
        let args = build_argv(&sample).unwrap();
        assert_eq!(
            args,
            vec![
                "-p",
                "--output-format",
                "json",
                "--model",
                "grok-4.7",
                "--mode",
                "ask",
                "--workspace",
                "/work/tree",
                "--resume",
                "cursor-session",
                "--",
                "--mode",
            ]
        );
        let flags = flags_before_prompt(&args);
        assert_eq!(flags.iter().filter(|arg| *arg == "--mode").count(), 1);
        assert_eq!(flags.iter().filter(|arg| *arg == "ask").count(), 1);
        for forbidden in [
            "--force",
            "--sandbox",
            "--trust",
            "--yolo",
            "--api-key",
            "agent",
            "cursor",
            "must-not-matter",
        ] {
            assert!(!flags.iter().any(|arg| arg == forbidden), "{args:?}");
        }
    }

    #[test]
    fn default_program_is_cursor_agent_entrypoint() {
        assert_eq!(CursorCliHarness::new().bin, "cursor-agent");
        assert_eq!(CursorCliHarness::default().bin, "cursor-agent");
    }

    #[test]
    fn custom_endpoint_is_rejected_before_argv_on_readonly_and_full() {
        for sandbox in [Sandbox::ReadOnly, Sandbox::Full] {
            for base_url in ["https://endpoint.example", " https://endpoint.example "] {
                let mut sample = job("hello");
                sample.sandbox = sandbox;
                sample.endpoint = Some(Endpoint {
                    base_url: base_url.into(),
                    auth: Some(AuthMaterial {
                        style: AuthStyle::Bearer,
                        secret: Secret::new("must-not-matter"),
                    }),
                });
                let err = build_argv(&sample).unwrap_err();
                assert_eq!(err.kind, ErrorKind::Unsupported);
                assert!(err.message.contains("custom endpoint"), "{}", err.message);
                assert!(!err.message.contains("must-not-matter"));
                assert!(!err.message.contains("https://endpoint.example"));
            }
        }
    }

    #[test]
    fn whitespace_only_base_url_is_not_a_custom_endpoint() {
        for sandbox in [Sandbox::ReadOnly, Sandbox::Full] {
            for blank in ["   ", "\t", "\n", " \t\n "] {
                let mut sample = job("hello");
                sample.sandbox = sandbox;
                sample.endpoint = Some(Endpoint {
                    base_url: blank.into(),
                    auth: Some(AuthMaterial {
                        style: AuthStyle::Bearer,
                        secret: Secret::new("must-not-matter"),
                    }),
                });
                let args = build_argv(&sample).unwrap_or_else(|err| {
                    panic!("{blank:?} {sandbox:?} must not be refused: {err}")
                });
                assert!(
                    args.iter().all(|arg| arg != blank && !arg.contains(blank)),
                    "{blank:?} {args:?}"
                );
                assert!(
                    !args.iter().any(|arg| arg.contains("must-not-matter")),
                    "{args:?}"
                );
            }
        }
    }

    #[test]
    fn argv_full_disables_sandbox_and_sets_force_before_prompt() {
        let mut sample = full_job("--force");
        let args = build_argv(&sample).unwrap();
        let flags = flags_before_prompt(&args);
        assert!(
            flags
                .windows(2)
                .any(|pair| pair == ["--sandbox", "disabled"])
        );
        assert!(flags.iter().any(|arg| arg == "--force"));
        assert!(!flags.iter().any(|arg| arg == "--trust"));
        assert!(!flags.iter().any(|arg| arg == "--yolo"));
        assert!(!flags.iter().any(|arg| arg == "--mode"));
        assert_eq!(args[args.len() - 2], "--");
        assert_eq!(args[args.len() - 1], "--force");
        assert_eq!(flags.iter().filter(|arg| *arg == "--force").count(), 1);
        sample.prompt = "hello".into();
        assert!(
            !build_argv(&sample)
                .unwrap()
                .iter()
                .any(|arg| arg == "--trust")
        );
    }

    #[test]
    fn argv_prompt_that_looks_like_a_flag_stays_behind_end_of_options() {
        for prompt in ["--force", "--yolo", "-p", "--", "acp", "- fix x"] {
            let args = build_argv(&full_job(prompt)).unwrap();
            assert_eq!(args[args.len() - 2], "--");
            assert_eq!(args[args.len() - 1], prompt);
            let flags = flags_before_prompt(&args);
            assert_eq!(flags.iter().filter(|arg| *arg == "--force").count(), 1);
            assert!(!flags.iter().any(|arg| arg == "--trust"), "{args:?}");
            assert!(!flags.iter().any(|arg| arg == "acp"), "{args:?}");
            assert!(!flags.iter().any(|arg| arg == "stream-json"), "{args:?}");
            assert!(!flags.iter().any(|arg| arg == "--api-key"), "{args:?}");
        }
    }

    #[test]
    fn argv_passes_model_workspace_and_resume_without_rewriting_effort() {
        let mut sample = full_job("answer\nthis");
        sample.model = ModelId::new("grok-4.7");
        sample.workdir = Some("/work/tree".into());
        sample.resume = Some("cursor-session".into());
        sample.params.effort = Some(Effort::Xhigh);
        sample.params.temperature = Some(0.2);
        sample
            .params
            .extra
            .insert("fast".into(), Value::Bool(false));
        sample.protocol = Protocol::AnthropicMessages;

        let with_params = build_argv(&sample).unwrap();
        sample.params = GenParams::default();
        sample.protocol = Protocol::OpenaiChat;
        let without_params = build_argv(&sample).unwrap();
        assert_eq!(with_params, without_params);
        assert_eq!(
            with_params,
            vec![
                "-p",
                "--output-format",
                "json",
                "--model",
                "grok-4.7",
                "--sandbox",
                "disabled",
                "--force",
                "--workspace",
                "/work/tree",
                "--resume",
                "cursor-session",
                "--",
                "answer\nthis",
            ]
        );
    }

    #[test]
    fn argv_omits_empty_model_resume_and_workdir() {
        let mut sample = full_job("hello");
        sample.model = ModelId::new("");
        sample.resume = Some(String::new());
        sample.workdir = Some("".into());
        let args = build_argv(&sample).unwrap();
        assert!(!args.iter().any(|arg| arg == "--model"));
        assert!(!args.iter().any(|arg| arg == "--resume"));
        assert!(!args.iter().any(|arg| arg == "--workspace"));
        assert!(!args.iter().any(|arg| arg == "--trust"));
    }

    fn assert_subscription_names_absent(env: &BTreeMap<String, String>) {
        assert!(!env.keys().any(|key| key.eq_ignore_ascii_case(ENV_API_KEY)
            || key.eq_ignore_ascii_case(ENV_API_ENDPOINT)));
    }

    #[test]
    fn build_env_strips_cursor_key_and_endpoint_after_every_source() {
        let parent = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("HOME".to_string(), "/tmp/home".to_string()),
            ("CURSOR_API_KEY".to_string(), "parent-secret".to_string()),
            (
                "cursor_api_key".to_string(),
                "parent-secret-lower".to_string(),
            ),
            (
                "CURSOR_API_ENDPOINT".to_string(),
                "https://parent.example".to_string(),
            ),
            (
                "Cursor_Api_Endpoint".to_string(),
                "https://parent-mixed.example".to_string(),
            ),
            ("EDITOR".to_string(), "vim".to_string()),
        ];
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);

        let scrubbed = harness.build_env(&full_job("hello")).unwrap();
        assert_eq!(scrubbed.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(scrubbed.get("HOME").map(String::as_str), Some("/tmp/home"));
        assert_subscription_names_absent(&scrubbed);
        assert!(!scrubbed.contains_key("EDITOR"));

        let mut allowed = full_job("hello");
        allowed.env.allow.extend([
            ENV_API_KEY.to_string(),
            "cursor_api_key".to_string(),
            ENV_API_ENDPOINT.to_string(),
            "Cursor_Api_Endpoint".to_string(),
            "EDITOR".to_string(),
        ]);
        let allowed_env = harness.build_env(&allowed).unwrap();
        assert_eq!(allowed_env.get("EDITOR").map(String::as_str), Some("vim"));
        assert_subscription_names_absent(&allowed_env);

        let mut sample = full_job("hello");
        let mut env = EnvPolicy {
            mode: InheritMode::Full,
            ..EnvPolicy::scrubbed()
        };
        env.allow
            .extend([ENV_API_KEY.to_string(), ENV_API_ENDPOINT.to_string()]);
        sample.env = env
            .clone()
            .inject(ENV_API_KEY, "injected-secret")
            .inject(ENV_API_ENDPOINT, "https://injected.example")
            .inject("EXPLICIT_CHILD", "yes");
        sample.endpoint = Some(Endpoint {
            base_url: String::new(),
            auth: Some(AuthMaterial {
                style: AuthStyle::Bearer,
                secret: Secret::new("endpoint-secret"),
            }),
        });
        let child = harness.build_env(&sample).unwrap();
        assert_eq!(child.get("EXPLICIT_CHILD").map(String::as_str), Some("yes"));
        assert_eq!(child.get("EDITOR").map(String::as_str), Some("vim"));
        assert_eq!(child.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_subscription_names_absent(&child);
        for forbidden in [
            "parent-secret",
            "parent-secret-lower",
            "https://parent.example",
            "https://parent-mixed.example",
            "injected-secret",
            "https://injected.example",
            "endpoint-secret",
        ] {
            assert!(
                !child.values().any(|value| value.contains(forbidden)),
                "{forbidden} reached the child"
            );
        }

        let mut lower_sample = full_job("hello");
        lower_sample.env = env
            .inject("cursor_api_key", "injected-secret-lower")
            .inject("cursor_api_endpoint", "https://injected-lower.example")
            .inject("EXPLICIT_CHILD", "yes");
        let lower_child = harness.build_env(&lower_sample).unwrap();
        assert_eq!(
            lower_child.get("EXPLICIT_CHILD").map(String::as_str),
            Some("yes")
        );
        assert_subscription_names_absent(&lower_child);
        assert!(
            !lower_child
                .values()
                .any(|value| value.contains("injected-secret-lower")
                    || value.contains("https://injected-lower.example"))
        );

        sample.endpoint = Some(Endpoint {
            base_url: "https://endpoint.example".into(),
            auth: Some(AuthMaterial {
                style: AuthStyle::XApiKey,
                secret: Secret::new("must-not-leak"),
            }),
        });
        let blocked = harness.build_env(&sample).unwrap();
        assert_subscription_names_absent(&blocked);
        assert!(
            !blocked
                .values()
                .any(|value| value.contains("must-not-leak"))
        );
        assert!(
            !blocked
                .values()
                .any(|value| value.contains("https://endpoint.example"))
        );
    }

    #[test]
    fn parse_success_keeps_result_and_session_and_ignores_extra_fields() {
        let doc = serde_json::json!({
            "type": "result",
            "subtype": "success",
            "is_error": false,
            "duration_ms": 5,
            "duration_api_ms": 4,
            "result": "line1\nline2",
            "session_id": "cursor-session",
            "request_id": "req-1",
            "usage": {"input_tokens": 9, "output_tokens": 8}
        });
        let parsed = parse_cursor_json(&format!("{doc}\n"));
        assert!(!parsed.is_error);
        assert_eq!(parsed.text, "line1\nline2");
        assert_eq!(parsed.native_session_id.as_deref(), Some("cursor-session"));
        assert_eq!(parsed.subtype.as_deref(), Some("success"));
    }

    fn classify_output(stdout: &str, stream: bool) -> HarnessOutcome {
        let result = RunResult {
            termination: Termination::Exited(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
            stdin_write_error: None,
            duration: std::time::Duration::ZERO,
        };
        CursorCliHarness::new().classify(result, stream).unwrap()
    }

    #[test]
    fn one_round_usage_matches_the_same_stream_result() {
        let result = r#"{"type":"result","subtype":"success","is_error":false,"result":"ok","usage":{"inputTokens":12,"outputTokens":3,"cacheReadTokens":40,"cacheWriteTokens":5,"reasoningTokens":0}}"#;
        let expected = vyane_core::Usage {
            input_tokens: 57,
            output_tokens: 3,
            cached_input_tokens: Some(40),
            reasoning_tokens: Some(0),
        };
        for stream in [true, false] {
            assert_eq!(
                classify_output(result, stream).usage,
                Some(expected),
                "stream={stream}"
            );
        }
    }

    #[test]
    fn both_formats_require_two_totals_and_keep_explicit_zeros() {
        for stream in [false, true] {
            let classify = |usage: &str| {
                let doc = format!(r#"{{"type":"result","result":"ok","usage":{usage}}}"#);
                classify_output(&doc, stream).usage
            };
            assert_eq!(
                classify(r#"{"inputTokens":0,"outputTokens":0}"#),
                Some(vyane_core::Usage::default())
            );
            for unknown in [
                "null",
                r#"{"cacheReadTokens":6,"reasoningTokens":3}"#,
                r#"{"inputTokens":0,"reasoningTokens":2}"#,
                r#"{"outputTokens":2,"cacheReadTokens":3}"#,
                r#"{"inputTokens":-1,"outputTokens":2}"#,
                r#"{"inputTokens":2,"outputTokens":"2"}"#,
                r#"{"input_tokens":1,"output_tokens":2}"#,
                r#"{"inputTokens":2,"outputTokens":3,"cacheReadTokens":-1}"#,
                r#"{"inputTokens":2,"outputTokens":3,"cacheWriteTokens":"0"}"#,
                r#"{"inputTokens":18446744073709551615,"outputTokens":2,"cacheReadTokens":1}"#,
                r#"{"inputTokens":18446744073709551614,"outputTokens":2,"cacheReadTokens":1,"cacheWriteTokens":1}"#,
            ] {
                assert_eq!(classify(unknown), None, "stream={stream}, {unknown}");
            }
        }
    }

    #[test]
    fn cursor_cache_usage_keeps_optional_counts_and_exact_u64_max() {
        for (counts, total, cached) in [
            (r#"{"inputTokens":3,"outputTokens":4}"#, 3, None),
            (
                r#"{"inputTokens":3,"outputTokens":4,"cacheReadTokens":null}"#,
                3,
                None,
            ),
            (
                r#"{"inputTokens":0,"outputTokens":0,"cacheReadTokens":0,"cacheWriteTokens":0}"#,
                0,
                Some(0),
            ),
            (
                r#"{"inputTokens":0,"outputTokens":0,"cacheReadTokens":12}"#,
                12,
                Some(12),
            ),
            (
                r#"{"inputTokens":0,"outputTokens":0,"cacheWriteTokens":12}"#,
                12,
                None,
            ),
            (
                r#"{"inputTokens":18446744073709551613,"outputTokens":2,"cacheReadTokens":1,"cacheWriteTokens":1}"#,
                u64::MAX,
                Some(1),
            ),
        ] {
            let result = format!(r#"{{"type":"result","result":"ok","usage":{counts}}}"#);
            let usage = classify_output(&result, false).usage.unwrap();
            assert_eq!(usage.input_tokens, total, "{counts}");
            assert_eq!(usage.cached_input_tokens, cached, "{counts}");
        }
    }

    #[test]
    fn parse_allows_empty_result_and_missing_session() {
        let parsed = parse_cursor_json(
            r#"{"type":"result","subtype":"success","is_error":false,"result":"","session_id":""}"#,
        );
        assert!(!parsed.is_error);
        assert_eq!(parsed.text, "");
        assert_eq!(parsed.native_session_id, None);
    }

    #[test]
    fn parse_error_envelope_and_failed_subtype() {
        let flagged = parse_cursor_json(
            r#"{"type":"result","subtype":"error","is_error":true,"result":"boom"}"#,
        );
        assert!(flagged.is_error);
        assert_eq!(flagged.text, "boom");
        assert_eq!(flagged.subtype.as_deref(), Some("error"));

        let subtype = parse_cursor_json(
            r#"{"type":"result","subtype":"error_max_turns","is_error":false,"result":"stopped"}"#,
        );
        assert!(subtype.is_error);
        assert_eq!(subtype.subtype.as_deref(), Some("error_max_turns"));
    }

    #[test]
    fn parse_rejects_non_terminal_documents_without_copying_them() {
        let cases = [
            "not json at all partial answer should not leak",
            r#"["result"]"#,
            r#"{"type":"result","subtype":"success","is_error":false}"#,
            r#"{"subtype":"success","is_error":false,"result":"partial answer should not leak"}"#,
            r#"{"type":"assistant","result":"partial answer should not leak"}"#,
            r#"{"type":"result","subtype":"success","is_error":"false","result":"x"}"#,
            "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"ok\"}\n{\"result\":\"second\"}",
        ];
        for document in cases {
            let parsed = parse_cursor_json(document);
            assert!(parsed.is_error, "{document}");
            assert_eq!(parsed.subtype.as_deref(), Some("missing_result"));
            assert!(!parsed.text.contains("partial answer should not leak"));
            assert!(!parsed.text.contains("second"));
            assert!(parsed.text.contains("one-round"));
        }
    }

    #[test]
    fn kind_token_is_cursor_cli() {
        assert_eq!(
            CursorCliHarness::new().kind(),
            HarnessKind::Other("cursor-cli".into())
        );
        assert_eq!(CursorCliHarness::new().kind().as_str(), "cursor-cli");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_prepare_execution_unwraps_cursor_launcher_and_refuses_tampered_batch() {
        use std::fs;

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

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ver = root.join("versions").join("2026.12.04-3564be9");
        fs::create_dir_all(&ver).unwrap();
        let cmd_path = root.join("cursor-agent.cmd");
        let node_path = ver.join("node.exe");
        let index_path = ver.join("index.js");
        fs::write(&cmd_path, CURSOR_CMD).unwrap();
        fs::write(&node_path, b"MZ-fake-cursor-node").unwrap();
        fs::write(&index_path, b"// fake cursor entrypoint").unwrap();

        let parent = vec![
            ("Path".to_string(), root.display().to_string()),
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
            ("CURSOR_API_KEY".to_string(), "parent-secret".to_string()),
            ("UNALLOWED_VAR".to_string(), "scrubbed".to_string()),
            ("cursor_invoked_as".to_string(), "wrong-parent".to_string()),
        ];
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);
        assert!(harness.available().await);

        let mut sample = job("prompt & | \" ^ %");
        sample.env = EnvPolicy::scrubbed().inject("cursor_invoked_as", "overridden");
        let adapter_argv = build_argv(&sample).unwrap();
        let prepared = harness
            .prepare_execution_for_format(&sample, "json")
            .unwrap();
        assert!(
            prepared
                .program
                .eq_ignore_ascii_case(&node_path.display().to_string())
        );
        assert!(prepared.argv[0].eq_ignore_ascii_case(&index_path.display().to_string()));
        assert_eq!(&prepared.argv[1..], adapter_argv.as_slice());
        assert!(prepared.pinned_workspace.is_none());
        assert!(!prepared.argv.iter().any(|arg| arg == "--trust"));
        assert_eq!(
            prepared.env.get("CURSOR_INVOKED_AS").map(String::as_str),
            Some("cursor-agent.cmd")
        );
        assert!(!prepared.env.contains_key("cursor_invoked_as"));
        assert!(!prepared.env.contains_key("UNALLOWED_VAR"));
        assert_subscription_names_absent(&prepared.env);

        // Even with a plain batch-safe prompt `"hello"`, a tampered `.cmd` must
        // be refused rather than handed to `cmd.exe`.
        fs::write(&cmd_path, format!("{CURSOR_CMD}echo tampered\r\n")).unwrap();
        assert!(!harness.available().await);
        let safe_sample = job("hello");
        let err = harness
            .prepare_execution_for_format(&safe_sample, "json")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
    }

    #[cfg(windows)]
    #[test]
    fn windows_prepare_execution_trusts_only_verified_pinned_workspace() {
        use std::fs;
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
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

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ver = root.join("versions").join("2026.12.04-3564be9");
        fs::create_dir_all(&ver).unwrap();
        fs::write(root.join("cursor-agent.cmd"), CURSOR_CMD).unwrap();
        fs::write(ver.join("node.exe"), b"MZ-fake-cursor-node").unwrap();
        fs::write(ver.join("index.js"), b"// fake cursor entrypoint").unwrap();

        let parent = vec![
            ("Path".to_string(), root.display().to_string()),
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
        ];
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);

        let workspace = root.join("workspace");
        fs::create_dir(&workspace).unwrap();
        let nested = workspace.join("nested");
        fs::create_dir(&nested).unwrap();
        let unreviewed = root.join("unreviewed");
        fs::create_dir_all(unreviewed.join(".cursor")).unwrap();
        fs::write(unreviewed.join(".cursor").join("hooks.json"), "{}").unwrap();

        let mut with_workdir = job("hello");
        with_workdir.workdir = Some(workspace.clone());
        let adapter_argv = build_argv(&with_workdir).unwrap();
        assert!(
            !adapter_argv.iter().any(|arg| arg == "--trust"),
            "pure build_argv must not emit --trust without explicit authorization"
        );

        // Without an explicit grant, even a valid local workspace must NOT get --trust.
        {
            let prepared = harness
                .prepare_execution_for_format(&with_workdir, "json")
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                !flags.iter().any(|arg| arg == "--trust"),
                "ungranted workspace must not receive --trust: {:?}",
                prepared.argv
            );
            assert!(
                flags.windows(2).any(|pair| pair[0] == "--workspace"),
                "verified Windows workspace must carry --workspace: {:?}",
                prepared.argv
            );
            assert!(prepared.pinned_workspace.is_some());
            assert!(
                fs::rename(&workspace, root.join("renamed-while-pinned")).is_err(),
                "workspace must stay pinned while PreparedExecution is alive"
            );
        }

        // Only with an explicit identity-bound grant for `workspace` does
        // `workspace` itself receive `--trust`.
        let grant = vyane_core::securefile::TrustedWorkspaceGrant::authorize(&workspace).unwrap();
        let trusted_harness = harness.clone().with_trusted_workspace(grant);
        for format in ["json", "stream-json"] {
            let prepared = trusted_harness
                .prepare_execution_for_format(&with_workdir, format)
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                flags.iter().any(|arg| arg == "--trust"),
                "explicitly authorized workspace must receive --trust ({format}): {:?}",
                prepared.argv
            );
            let ws_arg = flags
                .windows(2)
                .find(|pair| pair[0] == "--workspace")
                .map(|pair| pair[1].as_str())
                .unwrap();
            assert_eq!(
                Path::new(ws_arg),
                prepared.pinned_workspace.as_ref().unwrap().ordinary_path()
            );
        }

        // Even on a harness carrying a grant for `workspace`, sibling dirs,
        // `..` traversals, subdirectories, and omitted workdir must NOT get `--trust`.
        for (label, candidate) in [
            ("unreviewed sibling", Some(unreviewed.clone())),
            (
                "relative traversal workspace/../unreviewed",
                Some(workspace.join("..").join("unreviewed")),
            ),
            ("nested subdirectory", Some(nested.clone())),
            ("none workdir", None),
        ] {
            let mut other = job("hello");
            other.workdir = candidate;
            let prepared = trusted_harness
                .prepare_execution_for_format(&other, "json")
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                !flags.iter().any(|arg| arg == "--trust"),
                "{label} must never inherit trust from another grant: {:?}",
                prepared.argv
            );
        }

        // Recreating a different directory at `workspace`'s path changes its
        // WindowsFileId, so the old grant must no longer match it.
        let moved_original = root.join("workspace-original");
        fs::rename(&workspace, &moved_original).unwrap();
        fs::create_dir(&workspace).unwrap();
        {
            let prepared = trusted_harness
                .prepare_execution_for_format(&with_workdir, "json")
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                !flags.iter().any(|arg| arg == "--trust"),
                "recreated directory with a new file ID must not inherit the old grant: {:?}",
                prepared.argv
            );
        }
        fs::remove_dir(&workspace).unwrap();
        fs::rename(&moved_original, &workspace).unwrap();

        // Sandbox::Write is still refused even with a valid workspace.
        let mut write_job = job("hello");
        write_job.sandbox = Sandbox::Write;
        write_job.workdir = Some(workspace.clone());
        let err = harness
            .prepare_execution_for_format(&write_job, "json")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);

        // A junction workspace must be refused before spawn.
        let junction = root.join("junction-workspace");
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&workspace)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(output.status.success(), "mklink /J failed");
        let mut junction_job = job("hello");
        junction_job.workdir = Some(junction.clone());
        let err = harness
            .prepare_execution_for_format(&junction_job, "json")
            .unwrap_err();
        let _ = fs::remove_dir(&junction);
        assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");

        // A hidden leaf workspace must be refused before spawn.
        let hidden = root.join("hidden-workspace");
        fs::create_dir(&hidden).unwrap();
        let status = std::process::Command::new("attrib")
            .arg("+H")
            .arg(&hidden)
            .status()
            .unwrap();
        assert!(status.success(), "attrib +H failed");
        let mut hidden_job = job("hello");
        hidden_job.workdir = Some(hidden);
        let err = harness
            .prepare_execution_for_format(&hidden_job, "json")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_unreviewed_readonly_traversal_and_acp_cwd_never_receive_trust() {
        use std::fs;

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

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ver = root.join("versions").join("2026.12.04-3564be9");
        fs::create_dir_all(&ver).unwrap();
        fs::write(root.join("cursor-agent.cmd"), CURSOR_CMD).unwrap();
        fs::write(ver.join("node.exe"), b"MZ-fake-cursor-node").unwrap();
        fs::write(ver.join("index.js"), b"// fake cursor entrypoint").unwrap();

        let unreviewed = root.join("unreviewed");
        fs::create_dir_all(unreviewed.join(".cursor")).unwrap();
        fs::write(unreviewed.join(".cursor").join("hooks.json"), "{}").unwrap();
        let allowed = root.join("allowed");
        fs::create_dir(&allowed).unwrap();

        let parent = vec![
            ("Path".to_string(), root.display().to_string()),
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
        ];
        // Default harness with no explicit workspace trust grant (matches CLI and ACP).
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);

        for (label, workdir, format, sandbox) in [
            (
                "readonly unreviewed json",
                unreviewed.clone(),
                "json",
                Sandbox::ReadOnly,
            ),
            (
                "readonly unreviewed stream/ACP cwd",
                unreviewed.clone(),
                "stream-json",
                Sandbox::ReadOnly,
            ),
            (
                "full unreviewed json",
                unreviewed.clone(),
                "json",
                Sandbox::Full,
            ),
            (
                "relative traversal allowed/../unreviewed",
                allowed.join("..").join("unreviewed"),
                "stream-json",
                Sandbox::ReadOnly,
            ),
        ] {
            let mut sample = job("hello");
            sample.sandbox = sandbox;
            sample.workdir = Some(workdir);
            let prepared = harness
                .prepare_execution_for_format(&sample, format)
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                !flags.iter().any(|arg| arg == "--trust"),
                "{label} must never receive --trust without an explicit identity-bound grant: {:?}",
                prepared.argv
            );
            let ws_arg = flags
                .windows(2)
                .find(|pair| pair[0] == "--workspace")
                .map(|pair| pair[1].as_str())
                .expect("workspace flag present");
            assert_eq!(
                Path::new(ws_arg),
                prepared.pinned_workspace.as_ref().unwrap().ordinary_path()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_lone_surrogate_workspace_is_refused_without_lossy_drift() {
        use std::ffi::OsString;
        use std::fs;
        use std::os::windows::ffi::OsStringExt;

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

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ver = root.join("versions").join("2026.12.04-3564be9");
        fs::create_dir_all(&ver).unwrap();
        fs::write(root.join("cursor-agent.cmd"), CURSOR_CMD).unwrap();
        fs::write(ver.join("node.exe"), b"MZ-fake-cursor-node").unwrap();
        fs::write(ver.join("index.js"), b"// fake cursor entrypoint").unwrap();

        let surrogate_name = OsString::from_wide(&[0x0078, 0xD800]);
        let surrogate_dir = root.join(&surrogate_name);
        let replacement_dir = root.join("x\u{FFFD}");
        fs::create_dir(&surrogate_dir).unwrap();
        fs::create_dir(&replacement_dir).unwrap();

        // Both core pinning and Cursor harness preparation must fail closed on
        // lone UTF-16 surrogates instead of lossily drifting to `x\u{FFFD}`.
        let pin_err = vyane_core::securefile::pin_workspace_directory(&surrogate_dir).unwrap_err();
        assert_eq!(
            pin_err.io_kind(),
            Some(std::io::ErrorKind::InvalidInput),
            "{pin_err}"
        );

        let parent = vec![
            ("Path".to_string(), root.display().to_string()),
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
        ];
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);
        let mut sample = job("hello");
        sample.workdir = Some(surrogate_dir);
        let argv_err = build_argv(&sample).unwrap_err();
        assert_eq!(argv_err.kind, ErrorKind::Unsupported, "{argv_err}");
        let err = harness
            .prepare_execution_for_format(&sample, "json")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_forwarding_shim_cannot_smuggle_trust_or_workspace_flags() {
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let real_exe = root.join("real-cursor.exe");
        fs::write(&real_exe, b"MZ-fake-cursor-exe").unwrap();
        let cmd_path = root.join("cursor-agent.cmd");

        let unreviewed = root.join("unreviewed");
        fs::create_dir_all(unreviewed.join(".cursor")).unwrap();
        fs::write(unreviewed.join(".cursor").join("hooks.json"), "{}").unwrap();

        let parent = vec![
            ("Path".to_string(), root.display().to_string()),
            ("SystemRoot".to_string(), r"C:\Windows".to_string()),
        ];
        let harness =
            CursorCliHarness::with_binary_and_parent_env_for_tests("cursor-agent", parent);

        // 1. Transparent forwarding shim with no fixed args succeeds and never
        //    emits `--trust` without an explicit TrustedWorkspaceGrant.
        fs::write(&cmd_path, "@\"%~dp0real-cursor.exe\" %*\r\n").unwrap();
        for format in ["json", "stream-json"] {
            let mut sample = job("hello");
            sample.workdir = Some(unreviewed.clone());
            let prepared = harness
                .prepare_execution_for_format(&sample, format)
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                !flags.iter().any(|arg| arg == "--trust"),
                "transparent shim must not add --trust ({format}): {:?}",
                prepared.argv
            );
            let ws_arg = flags
                .windows(2)
                .find(|pair| pair[0] == "--workspace")
                .map(|pair| pair[1].as_str())
                .unwrap();
            assert_eq!(
                Path::new(ws_arg),
                prepared.pinned_workspace.as_ref().unwrap().ordinary_path()
            );
        }

        // 2. Forwarding shims that inject trust, workspace, add-dir, or `--`
        //    fixed prefix flags must be refused fail-closed on both CLI JSON
        //    and streaming/ACP paths (with or without a workdir).
        let elsewhere = root.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let elsewhere_str = elsewhere.to_str().unwrap();
        let smuggling_shims = [
            (
                "bare --trust",
                "@\"%~dp0real-cursor.exe\" --trust %*\r\n".to_string(),
            ),
            (
                "equals --trust=true",
                "@\"%~dp0real-cursor.exe\" --trust=true %*\r\n".to_string(),
            ),
            (
                "uppercase --TRUST",
                "@\"%~dp0real-cursor.exe\" --TRUST %*\r\n".to_string(),
            ),
            (
                "separate --workspace",
                format!("@\"%~dp0real-cursor.exe\" --workspace \"{elsewhere_str}\" %*\r\n"),
            ),
            (
                "equals --workspace=",
                format!("@\"%~dp0real-cursor.exe\" \"--workspace={elsewhere_str}\" %*\r\n"),
            ),
            (
                "separate --add-dir",
                format!("@\"%~dp0real-cursor.exe\" --add-dir \"{elsewhere_str}\" %*\r\n"),
            ),
            (
                "separate --plugin-dir",
                format!("@\"%~dp0real-cursor.exe\" --plugin-dir \"{elsewhere_str}\" %*\r\n"),
            ),
            (
                "short -w worktree",
                "@\"%~dp0real-cursor.exe\" -w %*\r\n".to_string(),
            ),
            (
                "long --worktree",
                "@\"%~dp0real-cursor.exe\" --worktree %*\r\n".to_string(),
            ),
            (
                "short -f force",
                "@\"%~dp0real-cursor.exe\" -f %*\r\n".to_string(),
            ),
            (
                "long --yolo",
                "@\"%~dp0real-cursor.exe\" --yolo %*\r\n".to_string(),
            ),
            (
                "long --approve-mcps",
                "@\"%~dp0real-cursor.exe\" --approve-mcps %*\r\n".to_string(),
            ),
            (
                "long --sandbox disabled",
                "@\"%~dp0real-cursor.exe\" --sandbox disabled %*\r\n".to_string(),
            ),
            (
                "end-of-options --",
                "@\"%~dp0real-cursor.exe\" -- %*\r\n".to_string(),
            ),
        ];

        let grant = vyane_core::securefile::TrustedWorkspaceGrant::authorize(&unreviewed).unwrap();
        let trusted_harness = harness.clone().with_trusted_workspace(grant);

        // Transparent shim with an explicit grant still passes and emits `--trust`.
        for format in ["json", "stream-json"] {
            let mut sample = job("hello");
            sample.workdir = Some(unreviewed.clone());
            let prepared = trusted_harness
                .prepare_execution_for_format(&sample, format)
                .unwrap();
            let flags = flags_before_prompt(&prepared.argv);
            assert!(
                flags.iter().any(|arg| arg == "--trust"),
                "transparent shim with explicit grant must include --trust ({format}): {:?}",
                prepared.argv
            );
        }

        for (label, content) in smuggling_shims {
            fs::write(&cmd_path, &content).unwrap();
            for (workdir_label, workdir) in [
                ("with unreviewed workdir", Some(unreviewed.clone())),
                ("without workdir", None),
            ] {
                for format in ["json", "stream-json"] {
                    let mut sample = job("hello");
                    sample.workdir = workdir.clone();
                    let err = harness
                        .prepare_execution_for_format(&sample, format)
                        .unwrap_err();
                    assert_eq!(
                        err.kind,
                        ErrorKind::Unsupported,
                        "{label} ({workdir_label}, {format}) must be refused: {err}"
                    );
                }
            }
            // Even when a valid grant is attached, a shim smuggling `--trust`
            // or workspace flags must remain refused.
            let mut granted_sample = job("hello");
            granted_sample.workdir = Some(unreviewed.clone());
            let err = trusted_harness
                .prepare_execution_for_format(&granted_sample, "json")
                .unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::Unsupported,
                "{label} (with grant) must remain refused: {err}"
            );
        }
    }

    #[test]
    fn launcher_prefix_validation_blocks_overrides_and_allows_vendor_entrypoint() {
        let adapter_argv = build_argv(&job("hello")).unwrap();

        // Empty prefix (direct binary or transparent forwarding shim) passes.
        assert!(launcher_prefix_violation(&[]).is_none());
        validate_launch_plan_args(&adapter_argv, &adapter_argv, None, false).unwrap();

        // Official vendor entrypoint path passes.
        let mut vendor_args = vec![r"C:\cursor\versions\2026.12.10\index.js".to_string()];
        vendor_args.extend(adapter_argv.iter().cloned());
        validate_launch_plan_args(&vendor_args, &adapter_argv, None, false).unwrap();

        // Forbidden prefix options are rejected regardless of casing or `=`.
        for bad in [
            "--trust",
            "--trust=true",
            "--TRUST",
            "--workspace",
            "--workspace=/tmp/other",
            "--add-dir",
            "--add-dir=/tmp/other",
            "--plugin-dir",
            "--worktree",
            "--worktree-base=main",
            "--skip-worktree-setup",
            "--force",
            "--yolo",
            "--approve-mcps",
            "--sandbox",
            "--sandbox=disabled",
            "--auto-review",
            "--mode",
            "--mode=plan",
            "--plan",
            "-w",
            "-f",
            "-fw",
            "--",
        ] {
            let prefix = vec![bad.to_string()];
            assert!(
                launcher_prefix_violation(&prefix).is_some(),
                "expected {bad:?} to be rejected"
            );
            let mut plan_args = prefix;
            plan_args.extend(adapter_argv.iter().cloned());
            let err =
                validate_launch_plan_args(&plan_args, &adapter_argv, None, false).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Unsupported, "{bad:?}: {err}");
        }

        // Altered suffix is refused fail-closed.
        let mut altered = adapter_argv.clone();
        altered.pop();
        let err = validate_launch_plan_args(&altered, &adapter_argv, None, false).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");
    }
}
