//! [`Harness`] for the Antigravity CLI (`agy`) — read-only turns only.
//!
//! On Linux, one headless turn is wrapped inside the bubblewrap read-only view
//! from [`crate::readonly_view`]:
//!
//! ```text
//! bwrap <read-only view> -- agy -p= --input-format stream-json
//!     --output-format stream-json --disable-slash-commands
//!     --model <id> [--effort low|medium|high] [--conversation <id>]
//!     --add-dir <workdir>
//! ```
//!
//! The prompt travels over stdin as one NDJSON line:
//! `{"event":"user","message":{"content":"<prompt>"}}\n`. `-p=` stays attached
//! as one argv token so the CLI's short-option parser does not consume the
//! following flag as the print prompt.
//!
//! * **Read-only only**: `Sandbox::Write` and `Sandbox::Full` are refused
//!   before spawn with [`ErrorKind::Unsupported`] on every platform.
//! * **Mandatory view (fail-closed)**: on Linux, `bwrap` and
//!   [`crate::readonly_view::readonly_view_prefix`] must succeed; missing
//!   `bwrap` or an invalid view fails closed and never falls back to bare
//!   `agy`. On Windows, execution runs inside a `vyane-win-sandbox`
//!   AppContainer read-only workspace snapshot (`vyane.agy`), failing closed
//!   if the sandbox profile has not been initialized via
//!   `vyane sandbox agy login`. On other hosts (such as macOS), `run()` fails
//!   closed with [`ErrorKind::Unsupported`].
//! * **Strict option allowlist**: `model` must be explicit, non-empty,
//!   without leading/trailing whitespace, without `/` routing prefixes, and
//!   without a leading `-` (and must match the caller-configured
//!   `allowed_models` when set). `effort` accepts only `"low"`, `"medium"`, or
//!   `"high"`. Only private view options, `provider`, and identity keys are
//!   stripped from `params.extra`; any unknown key is refused before spawn.
//! * **No endpoint injection**: a `job.endpoint` base URL override or any
//!   credential, and `job.harness_lifecycle_reporter`, are refused before
//!   spawn. A whitespace-only base URL is not an override.
//!
//! Callers construct [`AgyHarness`] directly; it is not wired into the service
//! assembler or automatic routing, failover, or broadcast pools.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", windows, test))]
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;
use vyane_core::error::{ErrorKind, Result, VyaneError};
use vyane_core::run::Usage;
use vyane_core::target::{Endpoint, HarnessKind, Sandbox};
use vyane_core::traits::{Harness, HarnessJob, HarnessOutcome};

#[cfg(target_os = "linux")]
use crate::readonly_view::find_hardlink_escapes;
use crate::readonly_view::{VIEW_DBUS_SOCKET_KEY, VIEW_HIDE_PATHS_KEY};
#[cfg(target_os = "linux")]
use crate::spawn::{
    RunControl, RunResult, Termination, env_key_list, materialize_env, parent_env_snapshot,
    run_capture_with_stdin,
};

/// Documented `agy` CLI binary name, resolved on `PATH` at launch time.
const BIN: &str = "agy";

/// Stable [`HarnessKind::Other`] token for this adapter.
const KIND: &str = "agy";

/// Allowed `--effort` values accepted by `agy`.
pub const AGY_EFFORTS: &[&str] = &["low", "medium", "high"];

/// Environment variable overriding `agy`'s writable state directory inside the
/// read-only view.
pub const AGY_STATE_DIR_ENV: &str = "VYANE_AGY_STATE_DIR";

/// Environment variable overriding the Windows AppContainer sandbox root
/// directory (`%LOCALAPPDATA%\vyane\agy-appcontainer` by default).
pub const AGY_AC_ROOT_ENV: &str = vyane_win_sandbox::ROOT_ENV;

const IDENTITY_KEYS: &[&str] = &[
    "owner_user_id",
    "bound_owner",
    "run_id",
    "owner-user-id",
    "bound-owner",
    "run-id",
];

const MISSING_RESULT_ERROR: &str = "agy stream ended without a result event";

/// Parsed result extracted from an `agy --output-format stream-json` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyParsedOutput {
    pub text: String,
    pub session_id: String,
    pub error: String,
    pub usage: Option<Usage>,
}

/// Optional metadata recovered from `agy` `init` and `result` NDJSON events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgyResultMetadata {
    pub model: Option<String>,
    pub duration_ms: Option<u64>,
}

/// Validated launch parameters computed before building the read-only view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgyPreparedLaunch {
    pub vendor_argv: Vec<String>,
    pub stdin_payload: String,
    pub workdir: PathBuf,
    pub dbus_socket: Option<String>,
    pub hide_paths: Vec<PathBuf>,
}

/// Read-only [`Harness`] adapter for one `agy` `stream-json` turn.
#[derive(Debug, Clone)]
pub struct AgyHarness {
    bin: String,
    expected_model: Option<String>,
    allowed_models: Option<BTreeSet<String>>,
    state_dir: Option<PathBuf>,
    ac_root: Option<PathBuf>,
    ac_profile: Option<String>,
    parent_env: Option<Vec<(String, String)>>,
}

impl AgyHarness {
    /// Construct an adapter using the default `"agy"` binary name.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bin: BIN.to_owned(),
            expected_model: None,
            allowed_models: None,
            state_dir: None,
            ac_root: None,
            ac_profile: None,
            parent_env: None,
        }
    }

    /// Construct an adapter targeting an explicit `agy` binary path or name.
    #[must_use]
    pub fn with_binary(bin: impl Into<String>) -> Self {
        Self {
            bin: bin.into(),
            expected_model: None,
            allowed_models: None,
            state_dir: None,
            ac_root: None,
            ac_profile: None,
            parent_env: None,
        }
    }

    /// Restrict execution to an exact caller-configured set of model IDs.
    #[must_use]
    pub fn with_allowed_models<I, S>(mut self, models: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_models = Some(models.into_iter().map(Into::into).collect());
        self
    }

    /// Override `agy`'s writable state directory inside the read-only view.
    #[must_use]
    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Override the Windows AppContainer sandbox root directory.
    #[must_use]
    pub fn with_appcontainer_root(mut self, dir: impl Into<PathBuf>) -> Self {
        self.ac_root = Some(dir.into());
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_appcontainer_test_profile(mut self, profile: impl Into<String>) -> Self {
        self.ac_profile = Some(profile.into());
        self
    }

    #[doc(hidden)]
    #[must_use]
    pub fn with_binary_and_parent_env_for_tests(
        bin: impl Into<String>,
        parent_env: Vec<(String, String)>,
    ) -> Self {
        Self {
            bin: bin.into(),
            expected_model: None,
            allowed_models: None,
            state_dir: None,
            ac_root: None,
            ac_profile: None,
            parent_env: Some(parent_env),
        }
    }

    /// Validate all job inputs and construct the bare vendor argv plus NDJSON
    /// stdin payload without spawning any process.
    pub fn prepare_launch(&self, job: &HarnessJob) -> Result<AgyPreparedLaunch> {
        prepare_launch_inner(&self.bin, self.allowed_models.as_ref(), job)
    }

    /// Build the bubblewrap-wrapped command argv using `search_path` to locate
    /// `bwrap`. Fails closed if `bwrap` is missing or any view path check fails.
    pub fn build_readonly_view_argv(
        &self,
        job: &HarnessJob,
        search_path: Option<&OsStr>,
    ) -> Result<(Vec<String>, AgyPreparedLaunch, PathBuf)> {
        let prepared = self.prepare_launch(job)?;
        let state_dir = self.resolved_state_dir()?;
        let prefix = crate::readonly_view::readonly_view_prefix_with_search_path(
            &prepared.workdir,
            std::slice::from_ref(&state_dir),
            &prepared.hide_paths,
            search_path,
        )
        .map_err(|err| VyaneError::new(ErrorKind::Unsupported, err.to_string()))?;
        let mut argv = prefix;
        argv.extend(prepared.vendor_argv.iter().cloned());
        Ok((argv, prepared, state_dir))
    }

    fn resolved_state_dir(&self) -> Result<PathBuf> {
        let env_override = self
            .parent_env
            .as_ref()
            .and_then(|pairs| {
                pairs
                    .iter()
                    .find(|(k, _)| k == AGY_STATE_DIR_ENV)
                    .map(|(_, v)| v.clone())
            })
            .or_else(|| std::env::var(AGY_STATE_DIR_ENV).ok());
        agy_state_dir_with_env(self.state_dir.as_deref(), env_override.as_deref())
    }

    /// Resolve the Windows AppContainer sandbox root directory configured on
    /// this adapter (`with_appcontainer_root`, `VYANE_AGY_AC_ROOT`,
    /// `%LOCALAPPDATA%\vyane\agy-appcontainer`, or OS local data directory).
    pub fn resolved_appcontainer_root(&self) -> Result<PathBuf> {
        let ac_env = self.lookup_env(AGY_AC_ROOT_ENV);
        let local_appdata_env = self.lookup_env("LOCALAPPDATA");
        agy_appcontainer_root_with_env(
            self.ac_root.as_deref(),
            ac_env.as_deref(),
            local_appdata_env.as_deref(),
        )
    }

    /// Resolve and validate the Windows AppContainer profile moniker (`vyane.agy`
    /// in production, or a validated `vyane.agy.test.<uuid>` override in tests).
    pub fn resolved_appcontainer_profile(&self) -> Result<String> {
        if let Some(explicit) = self.ac_profile.as_deref() {
            return vyane_win_sandbox::validate_profile_name(explicit)
                .map(ToOwned::to_owned)
                .map_err(|err| VyaneError::new(ErrorKind::Config, err.to_string()));
        }
        let env_val = self.lookup_env(vyane_win_sandbox::TEST_PROFILE_ENV);
        vyane_win_sandbox::resolve_profile_from_override(env_val.as_deref().map(OsStr::new))
            .map_err(|err| VyaneError::new(ErrorKind::Config, err.to_string()))
    }

    fn lookup_env(&self, key: &str) -> Option<String> {
        if let Some(pairs) = self.parent_env.as_ref() {
            return pairs
                .iter()
                .rev()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.clone());
        }
        std::env::var(key).ok()
    }

    #[cfg(windows)]
    fn lookup_search_path(&self) -> Option<OsString> {
        if let Some(pairs) = self.parent_env.as_ref() {
            return Some(
                pairs
                    .iter()
                    .rev()
                    .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
                    .map(|(_, v)| OsString::from(v))
                    .unwrap_or_default(),
            );
        }
        std::env::var_os("PATH")
    }

    #[cfg(target_os = "linux")]
    fn classify_result(&self, result: RunResult) -> Result<HarnessOutcome> {
        match result.termination {
            Termination::Cancelled => Err(VyaneError::cancelled()),
            Termination::TimedOut => {
                Err(VyaneError::new(ErrorKind::Timeout, "agy harness timed out"))
            }
            Termination::Exited(code) => classify_exit(
                code,
                &result.stdout,
                &result.stderr,
                result.duration,
                self.expected_model.as_deref(),
            ),
        }
    }

    #[cfg(windows)]
    async fn run_windows(
        &self,
        job: HarnessJob,
        cancel: CancellationToken,
    ) -> Result<HarnessOutcome> {
        let prepared = self.prepare_launch(&job)?;
        if cancel.is_cancelled() {
            return Err(VyaneError::cancelled());
        }
        let ac_root = self.resolved_appcontainer_root()?;
        let ac_profile = self.resolved_appcontainer_profile()?;
        let bin = self.bin.clone();
        let search_path = self.lookup_search_path();
        let expected_model = self.expected_model.clone();
        let sandbox = job.sandbox;
        let timeout = job.timeout;

        tokio::task::spawn_blocking(move || {
            execute_windows_appcontainer_turn(
                &bin,
                search_path.as_deref(),
                &ac_root,
                &ac_profile,
                prepared,
                expected_model.as_deref(),
                sandbox,
                timeout,
                cancel,
            )
        })
        .await
        .map_err(|err| {
            VyaneError::new(
                ErrorKind::HarnessFailed,
                format!("Windows AppContainer worker task panicked or cancelled: {err}"),
            )
        })?
    }
}

impl Default for AgyHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve the Windows AppContainer sandbox root directory (`override_dir`,
/// else `VYANE_AGY_AC_ROOT`, else `%LOCALAPPDATA%\vyane\agy-appcontainer`, else
/// `<data_local_dir>/vyane/agy-appcontainer`).
pub fn agy_appcontainer_root(override_dir: Option<&Path>) -> Result<PathBuf> {
    let ac_env = std::env::var(AGY_AC_ROOT_ENV).ok();
    let local_appdata = std::env::var("LOCALAPPDATA").ok();
    agy_appcontainer_root_with_env(override_dir, ac_env.as_deref(), local_appdata.as_deref())
}

fn agy_appcontainer_root_with_env(
    override_dir: Option<&Path>,
    ac_root_env: Option<&str>,
    local_appdata_env: Option<&str>,
) -> Result<PathBuf> {
    if let Some(dir) = override_dir {
        if dir.as_os_str().is_empty() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "agy AppContainer root override must not be empty",
            ));
        }
        if !dir.is_absolute() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "agy AppContainer root override must be an absolute path",
            ));
        }
        return Ok(dir.to_path_buf());
    }
    if let Some(raw) = ac_root_env {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if !path.is_absolute() {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    "VYANE_AGY_AC_ROOT must be an absolute path",
                ));
            }
            return Ok(path);
        }
    }
    if let Some(raw) = local_appdata_env {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let base = PathBuf::from(trimmed);
            if !base.is_absolute() {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    "LOCALAPPDATA must be an absolute path",
                ));
            }
            return Ok(base.join("vyane").join("agy-appcontainer"));
        }
    }
    let base = dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| {
            VyaneError::new(
                ErrorKind::Config,
                "cannot resolve local application data directory for agy AppContainer root",
            )
        })?;
    Ok(base.join("vyane").join("agy-appcontainer"))
}

/// Convert `prepare_launch`'s `vendor_argv` into the argument slice passed to
/// [`vyane_win_sandbox::AppContainerSpec`], omitting the leading executable
/// token and trailing `--add-dir <workdir>` pair (because `vyane-win-sandbox`
/// stages the binary and appends `--add-dir <snapshot_dir>`).
#[must_use]
pub fn appcontainer_vendor_args(vendor_argv: &[String]) -> Vec<OsString> {
    let without_bin = vendor_argv.get(1..).unwrap_or(&[]);
    let stripped = if without_bin.len() >= 2 && without_bin[without_bin.len() - 2] == "--add-dir" {
        &without_bin[..without_bin.len() - 2]
    } else {
        without_bin
    };
    stripped.iter().map(OsString::from).collect()
}

/// Resolve `agy`'s writable state directory (`override_dir`, else
/// `VYANE_AGY_STATE_DIR`, else `<home>/.gemini/antigravity-cli`).
pub fn agy_state_dir(override_dir: Option<&Path>) -> Result<PathBuf> {
    let env_val = std::env::var(AGY_STATE_DIR_ENV).ok();
    agy_state_dir_with_env(override_dir, env_val.as_deref())
}

fn agy_state_dir_with_env(
    override_dir: Option<&Path>,
    env_override: Option<&str>,
) -> Result<PathBuf> {
    if let Some(dir) = override_dir {
        if dir.as_os_str().is_empty() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "agy state_dir override must not be empty",
            ));
        }
        return Ok(dir.to_path_buf());
    }
    if let Some(raw) = env_override {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| {
        VyaneError::new(
            ErrorKind::Config,
            "cannot resolve home directory for agy state directory",
        )
    })?;
    Ok(home.join(".gemini").join("antigravity-cli"))
}

/// Build the single NDJSON user message written to `agy`'s stdin.
#[must_use]
pub fn build_agy_stdin_payload(prompt: &str) -> String {
    let mut line = json!({
        "event": "user",
        "message": { "content": prompt }
    })
    .to_string();
    line.push('\n');
    line
}

/// Parse `agy --output-format stream-json` NDJSON lines into answer text,
/// conversation ID, error message, and normalized token usage.
#[must_use]
pub fn parse_agy_output(lines: &[String]) -> AgyParsedOutput {
    let Some(result) = last_result_object(lines) else {
        return AgyParsedOutput {
            text: lines.join("\n"),
            session_id: String::new(),
            error: MISSING_RESULT_ERROR.to_owned(),
            usage: None,
        };
    };

    let text = result
        .get("response")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let session_id = result
        .get("conversation_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let status = result.get("status");
    let error = if status.and_then(Value::as_str) == Some("SUCCESS") {
        String::new()
    } else if let Some(detail) = result
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        detail.to_owned()
    } else {
        format!("agy result status={}", format_status_value(status))
    };

    let usage = result
        .get("usage")
        .and_then(Value::as_object)
        .and_then(parse_usage_object);

    AgyParsedOutput {
        text,
        session_id,
        error,
        usage,
    }
}

/// Extract observed `init.model` and `result.duration_seconds` (in ms) from
/// `agy` NDJSON lines.
#[must_use]
pub fn parse_agy_metadata(lines: &[String]) -> AgyResultMetadata {
    let mut model = None;
    for event in parsed_events(lines) {
        if event.get("event").and_then(Value::as_str) != Some("init") {
            continue;
        }
        if let Some(init_model) = event
            .get("init")
            .and_then(Value::as_object)
            .and_then(|init| init.get("model"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            model = Some(init_model.to_owned());
        }
    }

    let duration_ms = last_result_object(lines)
        .and_then(|res| res.get("duration_seconds").and_then(Value::as_f64))
        .filter(|secs| secs.is_finite() && *secs > 0.0)
        .map(|secs| (secs * 1000.0) as u64);

    AgyResultMetadata { model, duration_ms }
}

fn parsed_events(lines: &[String]) -> Vec<Map<String, Value>> {
    let mut events = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if map.get("event").and_then(Value::as_str).is_some() {
            events.push(map);
        }
    }
    events
}

fn last_result_object(lines: &[String]) -> Option<Map<String, Value>> {
    let mut found = None;
    for mut event in parsed_events(lines) {
        if event.get("event").and_then(Value::as_str) == Some("result")
            && let Some(Value::Object(result_obj)) = event.remove("result")
        {
            found = Some(result_obj);
        }
    }
    found
}

fn format_status_value(status: Option<&Value>) -> String {
    match status {
        Some(Value::String(s)) => format!("'{s}'"),
        Some(Value::Null) | None => "None".to_owned(),
        Some(other) => other.to_string(),
    }
}

fn parse_nonneg_u64(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(num)) => {
            if let Some(u) = num.as_u64() {
                u
            } else if let Some(i) = num.as_i64() {
                u64::try_from(i).unwrap_or(0)
            } else if let Some(f) = num.as_f64()
                && f.is_finite()
                && f > 0.0
            {
                f as u64
            } else {
                0
            }
        }
        Some(Value::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn parse_optional_nonneg_u64(value: Option<&Value>) -> Option<u64> {
    let raw = value?;
    if raw.is_null() {
        return None;
    }
    let parsed = parse_nonneg_u64(Some(raw));
    Some(parsed)
}

fn parse_usage_object(usage: &Map<String, Value>) -> Option<Usage> {
    let input_tokens = parse_nonneg_u64(usage.get("input_tokens"));
    let output_tokens = parse_nonneg_u64(usage.get("output_tokens"));
    let thinking_opt = parse_optional_nonneg_u64(usage.get("thinking_tokens"));
    let cache_read_opt = parse_optional_nonneg_u64(usage.get("cache_read_tokens"));
    let total_raw = parse_nonneg_u64(usage.get("total_tokens"));
    let total_tokens = if total_raw > 0 {
        total_raw
    } else {
        input_tokens.saturating_add(output_tokens)
    };
    let thinking = thinking_opt.unwrap_or(0);
    let cache_read = cache_read_opt.unwrap_or(0);
    if input_tokens == 0
        && output_tokens == 0
        && total_tokens == 0
        && thinking == 0
        && cache_read == 0
    {
        return None;
    }
    Some(Usage {
        input_tokens,
        output_tokens,
        reasoning_tokens: thinking_opt.filter(|&v| v > 0),
        cached_input_tokens: cache_read_opt.filter(|&v| v > 0),
    })
}

fn prepare_launch_inner(
    bin: &str,
    allowed_models: Option<&BTreeSet<String>>,
    job: &HarnessJob,
) -> Result<AgyPreparedLaunch> {
    if job.sandbox != Sandbox::ReadOnly {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "agy harness supports Sandbox::ReadOnly only; write and full tiers are refused before spawn",
        ));
    }

    if let Some(endpoint) = &job.endpoint {
        reject_non_empty_endpoint(endpoint)?;
    }

    if job.harness_lifecycle_reporter.is_some() {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "agy harness uses stdin for prompt delivery and cannot share a lifecycle start gate",
        ));
    }

    let workdir = job
        .workdir
        .as_ref()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            VyaneError::new(
                ErrorKind::Config,
                "agy harness requires an explicit non-empty workdir for the read-only view",
            )
        })?
        .clone();

    let mut extra = job.params.extra.clone();

    // 1. Model: job.model if non-empty, else params.extra["model"].
    let extra_model = pop_optional_string(&mut extra, "model")?;
    let model = if !job.model.as_str().is_empty() {
        job.model.as_str().to_owned()
    } else {
        extra_model.unwrap_or_default()
    };
    validate_model(&model, allowed_models)?;

    // 2. Effort: params.extra["effort"] or params.extra["reasoning_effort"] or job.params.effort.
    let effort_extra = pop_optional_string(&mut extra, "effort")?;
    let reasoning_extra = pop_optional_string(&mut extra, "reasoning_effort")?;
    let effort = effort_extra
        .filter(|s| !s.is_empty())
        .or_else(|| reasoning_extra.filter(|s| !s.is_empty()))
        .or_else(|| job.params.effort.map(|e| e.as_str().to_owned()));
    if let Some(ref eff) = effort
        && !AGY_EFFORTS.contains(&eff.as_str())
    {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            format!("agy effort must be one of {AGY_EFFORTS:?}, got {eff:?}"),
        ));
    }

    // 3. View options, provider, and identity keys.
    let dbus_socket =
        pop_optional_string(&mut extra, VIEW_DBUS_SOCKET_KEY)?.filter(|s| !s.trim().is_empty());
    let hide_paths = pop_hide_paths(&mut extra)?;
    extra.remove("provider");
    for key in IDENTITY_KEYS {
        extra.remove(*key);
    }

    // 4. Strict allowlist: refuse any unknown remaining extra_args key.
    if !extra.is_empty() {
        let mut keys: Vec<&str> = extra.keys().map(String::as_str).collect();
        keys.sort_unstable();
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            format!("unsupported agy params.extra keys: {keys:?}"),
        ));
    }

    // 5. Optional resume conversation handle.
    let resume = job
        .resume
        .as_deref()
        .filter(|id| !id.is_empty())
        .map(validate_conversation_handle)
        .transpose()?;

    let mut vendor_argv = vec![
        bin.to_owned(),
        "-p=".to_owned(),
        "--input-format".to_owned(),
        "stream-json".to_owned(),
        "--output-format".to_owned(),
        "stream-json".to_owned(),
        "--disable-slash-commands".to_owned(),
        "--model".to_owned(),
        model,
    ];
    if let Some(eff) = effort {
        vendor_argv.push("--effort".to_owned());
        vendor_argv.push(eff);
    }
    if let Some(conv) = resume {
        vendor_argv.push("--conversation".to_owned());
        vendor_argv.push(conv);
    }
    vendor_argv.push("--add-dir".to_owned());
    vendor_argv.push(workdir.to_string_lossy().into_owned());

    let stdin_payload = build_agy_stdin_payload(&job.prompt);

    Ok(AgyPreparedLaunch {
        vendor_argv,
        stdin_payload,
        workdir,
        dbus_socket,
        hide_paths,
    })
}

fn reject_non_empty_endpoint(endpoint: &Endpoint) -> Result<()> {
    if endpoint.has_base_url_override() || endpoint.auth.is_some() {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "agy harness does not support custom endpoint base_url or credential injection",
        ));
    }
    Ok(())
}

fn pop_optional_string(extra: &mut Map<String, Value>, key: &str) -> Result<Option<String>> {
    let Some(val) = extra.remove(key) else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s)),
        _ => Err(VyaneError::new(
            ErrorKind::Config,
            format!("agy params.extra[{key:?}] must be a string"),
        )),
    }
}

fn pop_hide_paths(extra: &mut Map<String, Value>) -> Result<Vec<PathBuf>> {
    let Some(val) = extra.remove(VIEW_HIDE_PATHS_KEY) else {
        return Ok(Vec::new());
    };
    match val {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => {
            if s.trim().is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![PathBuf::from(s)])
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => {
                        if !s.trim().is_empty() {
                            out.push(PathBuf::from(s));
                        }
                    }
                    _ => {
                        return Err(VyaneError::new(
                            ErrorKind::Config,
                            format!(
                                "agy params.extra[{VIEW_HIDE_PATHS_KEY:?}] entries must be strings"
                            ),
                        ));
                    }
                }
            }
            Ok(out)
        }
        _ => Err(VyaneError::new(
            ErrorKind::Config,
            format!(
                "agy params.extra[{VIEW_HIDE_PATHS_KEY:?}] must be a string or array of strings"
            ),
        )),
    }
}

fn validate_model(model: &str, allowed_models: Option<&BTreeSet<String>>) -> Result<()> {
    if model.is_empty() {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy harness requires an explicit non-empty model id",
        ));
    }
    if model != model.trim() {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy model id must not have leading or trailing whitespace",
        ));
    }
    if model.contains('/') {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy model id must be a bare id without '/' routing prefixes",
        ));
    }
    if model.starts_with('-') {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy model id must not start with '-'",
        ));
    }
    if model.chars().any(char::is_control) {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy model id must not contain control characters",
        ));
    }
    if let Some(allowed) = allowed_models
        && !allowed.contains(model)
    {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            format!("agy model {model:?} is not in the configured allowed_models list"),
        ));
    }
    Ok(())
}

fn validate_conversation_handle(id: &str) -> Result<String> {
    if id.trim().is_empty()
        || id != id.trim()
        || id.starts_with('-')
        || id.chars().any(char::is_control)
    {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy conversation handle must be non-empty without leading '-' or control characters",
        ));
    }
    Ok(id.to_owned())
}

#[cfg(any(target_os = "linux", windows, test))]
fn classify_exit(
    code: i32,
    stdout: &str,
    stderr: &str,
    duration: Duration,
    expected_model: Option<&str>,
) -> Result<HarnessOutcome> {
    let mut lines: Vec<String> = stdout.lines().map(ToOwned::to_owned).collect();
    if let Some(expected) = expected_model {
        // Only the structured stdout stream is evidence. Check every init
        // before reducing to the last one, never text, labels, or stderr.
        let (family, level) = expected
            .rsplit_once('-')
            .ok_or_else(|| VyaneError::config("managed routing denied"))?;
        for event in parsed_events(&lines) {
            if event.get("event").and_then(Value::as_str) != Some("init") {
                continue;
            }
            if let Some(init) = event.get("init")
                && (init
                    .get("model")
                    .filter(|v| !v.is_null())
                    .is_some_and(|v| v.as_str() != Some(expected) && v.as_str() != Some(family))
                    || init
                        .get("effort")
                        .filter(|v| !v.is_null())
                        .is_some_and(|v| v.as_str() != Some(level)))
            {
                return Err(VyaneError::new(
                    ErrorKind::HarnessFailed,
                    "managed routing mismatch",
                ));
            }
        }
    } else {
        lines.extend(stderr.lines().map(ToOwned::to_owned));
    }
    let parsed = parse_agy_output(&lines);

    if code != 0 {
        let detail = if !parsed.error.is_empty() {
            parsed.error
        } else if !parsed.text.is_empty() {
            parsed.text
        } else {
            format!("agy exited with code {code}")
        };
        return Err(VyaneError::new(
            ErrorKind::HarnessFailed,
            format!("agy exited with code {code}: {detail}"),
        ));
    }
    if !parsed.error.is_empty() {
        return Err(VyaneError::new(ErrorKind::HarnessFailed, parsed.error));
    }
    let model = parse_agy_metadata(&lines).model;
    Ok(HarnessOutcome {
        text: parsed.text,
        native_session_id: (!parsed.session_id.is_empty()).then_some(parsed.session_id),
        usage: parsed.usage,
        model,
        exit_code: code,
        duration,
    })
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn execute_windows_appcontainer_turn(
    bin: &str,
    search_path: Option<&OsStr>,
    ac_root: &Path,
    ac_profile: &str,
    prepared: AgyPreparedLaunch,
    expected_model: Option<&str>,
    sandbox: Sandbox,
    timeout: Option<Duration>,
    cancel: CancellationToken,
) -> Result<HarnessOutcome> {
    use std::io::{Read as _, Write as _};

    // Read-only preflight probe: never writes registry entries or directories.
    let status = vyane_win_sandbox::doctor_with_profile(ac_root, ac_profile).map_err(|err| {
        VyaneError::new(
            ErrorKind::Unsupported,
            format!(
                "Windows AppContainer sandbox check failed: {err}; inspect with `vyane sandbox agy doctor`"
            ),
        )
    })?;
    if !status.available() {
        let guidance = if status.initialized && !status.backup_exclusions {
            "Windows AppContainer sandbox for agy is missing valid .kopiaignore backup exclusions; inspect with `vyane sandbox agy doctor` or reset via `vyane sandbox agy uninstall` and `vyane sandbox agy login`".to_owned()
        } else {
            format!(
                "Windows AppContainer sandbox for agy is not initialized or not signed in (registered={}, initialized={}, login_store_present={}); run `vyane sandbox agy login` first",
                status.registered, status.initialized, status.login_store_present
            )
        };
        return Err(VyaneError::new(ErrorKind::Unsupported, guidance));
    }

    if !prepared.workdir.is_dir() {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "agy workdir does not exist or is not a directory",
        ));
    }

    let executable =
        crate::probe::resolve_windows_standalone_exe(bin, search_path).map_err(|probe| {
            VyaneError::new(
                ErrorKind::SpawnFailed,
                format!(
                    "agy executable {bin:?} is not available ({})",
                    probe.reason.as_str()
                ),
            )
        })?;

    let args = appcontainer_vendor_args(&prepared.vendor_argv);
    let spec = vyane_win_sandbox::AppContainerSpec {
        root: ac_root,
        executable: &executable,
        workspace: &prepared.workdir,
        hide_paths: &prepared.hide_paths,
        args: &args,
        sandbox,
    };

    if cancel.is_cancelled() {
        return Err(VyaneError::cancelled());
    }

    let started = Instant::now();
    let mut child = vyane_win_sandbox::run_in_appcontainer_with_profile(&spec, ac_profile)
        .map_err(|err| {
            let kind = match err.kind() {
                std::io::ErrorKind::Unsupported => ErrorKind::Unsupported,
                std::io::ErrorKind::WouldBlock => ErrorKind::RateLimited,
                _ => ErrorKind::SpawnFailed,
            };
            VyaneError::with_source(
                kind,
                format!("failed launching agy inside Windows AppContainer: {err}"),
                err,
            )
        })?;

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let payload = prepared.stdin_payload.into_bytes();

    let stdin_handle = std::thread::spawn(move || -> Option<std::io::Error> {
        let mut tx = stdin_pipe?;
        tx.write_all(&payload).and_then(|()| tx.flush()).err()
    });

    let stdout_handle = std::thread::spawn(move || -> String {
        let Some(mut rx) = stdout_pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = rx.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let stderr_handle = std::thread::spawn(move || -> String {
        let Some(mut rx) = stderr_pipe else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = rx.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    enum WaitState {
        Exited(u32),
        Cancelled,
        TimedOut,
    }

    let poll_slice = Duration::from_millis(20);
    let wait_state = loop {
        if cancel.is_cancelled() {
            break WaitState::Cancelled;
        }
        if let Some(limit) = timeout
            && started.elapsed() >= limit
        {
            break WaitState::TimedOut;
        }
        let slice = timeout.map_or(poll_slice, |limit| {
            limit.saturating_sub(started.elapsed()).min(poll_slice)
        });
        match child.wait_timeout(slice) {
            Ok(Some(code)) => break WaitState::Exited(code),
            Ok(None) => {}
            Err(err) => {
                drop(child);
                let _ = stdin_handle.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(VyaneError::with_source(
                    ErrorKind::Io,
                    "failed waiting on Windows AppContainer agy process",
                    err,
                ));
            }
        }
    };

    let elapsed = started.elapsed();
    // Dropping `child` closes the kill-on-close Job Object, destroys the
    // off-screen desktop, removes `work/<uuid>`, and releases the slot lock,
    // ensuring any lingering grandchild pipe handles close immediately.
    drop(child);

    let stdin_err = stdin_handle.join().unwrap_or(None);
    let stdout_text = stdout_handle.join().unwrap_or_default();
    let stderr_text = stderr_handle.join().unwrap_or_default();

    match wait_state {
        WaitState::Cancelled => Err(VyaneError::cancelled()),
        WaitState::TimedOut => Err(VyaneError::new(ErrorKind::Timeout, "agy harness timed out")),
        WaitState::Exited(raw_code) => {
            if raw_code == 0
                && let Some(err) = stdin_err
            {
                return Err(VyaneError::with_source(
                    ErrorKind::Io,
                    "failed writing prompt to agy stdin",
                    err,
                ));
            }
            let exit_code = if raw_code == 0 {
                0
            } else {
                i32::try_from(raw_code)
                    .ok()
                    .filter(|&c| c != 0)
                    .unwrap_or(1)
            };
            classify_exit(
                exit_code,
                &stdout_text,
                &stderr_text,
                elapsed,
                expected_model,
            )
        }
    }
}

#[async_trait]
impl Harness for AgyHarness {
    fn kind(&self) -> HarnessKind {
        HarnessKind::Other(KIND.to_owned())
    }

    async fn available(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            crate::probe::binary_available(&self.bin).await
                && crate::probe::binary_available("bwrap").await
        }
        #[cfg(windows)]
        {
            let Ok(ac_root) = self.resolved_appcontainer_root() else {
                return false;
            };
            let Ok(ac_profile) = self.resolved_appcontainer_profile() else {
                return false;
            };
            let bin = self.bin.clone();
            let search_path = self.lookup_search_path();
            tokio::task::spawn_blocking(move || {
                crate::probe::resolve_windows_standalone_exe(&bin, search_path.as_deref()).is_ok()
                    && vyane_win_sandbox::check_available_with_profile(&ac_root, &ac_profile)
                        .unwrap_or(false)
            })
            .await
            .unwrap_or(false)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            false
        }
    }

    async fn run_scoped(
        &self,
        job: HarnessJob,
        context: vyane_core::HarnessExecutionContext,
        cancel: CancellationToken,
    ) -> Result<HarnessOutcome> {
        if context.pinned_workdir().is_some() || context.spawn_authority().is_some() {
            return Err(VyaneError::unsupported(
                "agy does not support pinned or live-authority execution",
            ));
        }
        if !context.verify_route() {
            return self.run(job, cancel).await;
        }
        let mut scoped = self.clone();
        scoped.expected_model = Some(job.model.as_str().to_owned());
        scoped.run(job, cancel).await
    }

    async fn run(&self, job: HarnessJob, cancel: CancellationToken) -> Result<HarnessOutcome> {
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = cancel;
            // Validate job options first so bad sandbox/model/effort/extra_args
            // fail with their specific reason even on unsupported hosts.
            let _prepared = self.prepare_launch(&job)?;
            Err(VyaneError::new(
                ErrorKind::Unsupported,
                "agy read-only sandbox requires Linux bubblewrap (bwrap) or Windows AppContainer; unconfined bare agy is never started",
            ))
        }

        #[cfg(windows)]
        {
            self.run_windows(job, cancel).await
        }

        #[cfg(target_os = "linux")]
        {
            let parent = self.parent_env.clone().unwrap_or_else(parent_env_snapshot);
            let search_path_str = parent
                .iter()
                .find(|(k, _)| k == "PATH")
                .map(|(_, v)| v.clone());
            let search_path = search_path_str.as_deref().map(OsStr::new);

            let (wrapped_argv, prepared, state_dir) =
                self.build_readonly_view_argv(&job, search_path)?;

            let mut iter = wrapped_argv.into_iter();
            let program = iter.next().ok_or_else(|| {
                VyaneError::new(
                    ErrorKind::Unsupported,
                    "readonly view prefix produced an empty argv",
                )
            })?;
            let args: Vec<String> = iter.collect();

            let env = materialize_env(&job.env, parent)?;
            tracing::debug!(
                harness = KIND,
                env_keys = %env_key_list(&env),
                "spawning agy inside read-only view"
            );

            let run_result = run_capture_with_stdin(
                &program,
                &args,
                Some(&prepared.workdir),
                &env,
                RunControl::new(cancel, job.timeout, None),
                prepared.stdin_payload.as_bytes(),
            )
            .await;

            // Post-run hardlink escape scan on the writable state dir; warns
            // without masking the subprocess outcome.
            match find_hardlink_escapes(&[state_dir.as_path()], None) {
                Ok(escapes) if !escapes.is_empty() => {
                    tracing::warn!(
                        harness = KIND,
                        count = escapes.len(),
                        "readonly_view.hardlink_escape_runtime detected after agy run"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        harness = KIND,
                        error = %err,
                        "post-run hardlink scan failed after agy run"
                    );
                }
                Ok(_) => {}
            }

            let finished = run_result?;
            self.classify_result(finished)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn s(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    #[test]
    fn whitespace_only_base_url_is_not_an_endpoint_override() {
        use vyane_core::EnvPolicy;
        use vyane_core::target::{AuthMaterial, AuthStyle, ModelId, Secret};
        use vyane_core::task::GenParams;

        for blank in ["   ", "\t", "\n", " \t\n "] {
            let endpoint = Endpoint {
                base_url: blank.into(),
                auth: None,
            };
            reject_non_empty_endpoint(&endpoint)
                .unwrap_or_else(|err| panic!("{blank:?} must not be an override: {err}"));

            let job = HarnessJob {
                prompt: "hello".into(),
                model: ModelId::new("example-model"),
                protocol: vyane_core::Protocol::OpenaiResponses,
                endpoint: Some(endpoint),
                params: GenParams::default(),
                workdir: Some(std::path::PathBuf::from(".")),
                sandbox: Sandbox::ReadOnly,
                resume: None,
                env: EnvPolicy::scrubbed(),
                timeout: None,
                harness_lifecycle_reporter: None,
            };
            let prepared = AgyHarness::new()
                .prepare_launch(&job)
                .unwrap_or_else(|err| panic!("{blank:?} must not refuse prepare: {err}"));
            assert!(
                prepared
                    .vendor_argv
                    .iter()
                    .all(|arg| arg != blank && !arg.contains(blank)),
                "{blank:?} {:?}",
                prepared.vendor_argv
            );
        }

        let padded = Endpoint {
            base_url: " https://endpoint.example ".into(),
            auth: None,
        };
        let err = reject_non_empty_endpoint(&padded).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);

        let authed = Endpoint {
            base_url: "\n".into(),
            auth: Some(AuthMaterial {
                style: AuthStyle::Bearer,
                secret: Secret::new("must-not-matter"),
            }),
        };
        let err = reject_non_empty_endpoint(&authed).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
        assert!(!err.message.contains("must-not-matter"));
    }

    #[test]
    fn stdin_payload_encodes_user_event_ndjson() {
        let payload = build_agy_stdin_payload("hello \"world\"\nline 2");
        assert!(payload.ends_with('\n'));
        let val: Value = serde_json::from_str(payload.trim_end()).unwrap();
        assert_eq!(val["event"], "user");
        assert_eq!(val["message"]["content"], "hello \"world\"\nline 2");
    }

    #[test]
    fn parse_output_ignores_noise_uses_last_result_and_maps_usage() {
        let lines = s(&[
            "WARN: noisy stderr line",
            r#"{"not_an_event": true}"#,
            r#"{"event": "init", "init": {"model": "example-model-v1"}}"#,
            r#"{"event": "step_update", "delta": "part 1"}"#,
            r#"{"event": "result", "result": {"status": "ERROR", "error": "stale"}}"#,
            r#"{"event": "result", "result": {"status": "SUCCESS", "response": "final answer", "conversation_id": "conv-42", "duration_seconds": 1.75, "usage": {"input_tokens": 120, "output_tokens": 45, "thinking_tokens": 30, "cache_read_tokens": 80, "total_tokens": 195}}}"#,
        ]);

        let parsed = parse_agy_output(&lines);
        assert_eq!(parsed.text, "final answer");
        assert_eq!(parsed.session_id, "conv-42");
        assert!(parsed.error.is_empty());
        assert_eq!(
            parsed.usage,
            Some(Usage {
                input_tokens: 120,
                output_tokens: 45,
                reasoning_tokens: Some(30),
                cached_input_tokens: Some(80),
            })
        );

        let meta = parse_agy_metadata(&lines);
        assert_eq!(meta.model.as_deref(), Some("example-model-v1"));
        assert_eq!(meta.duration_ms, Some(1750));
    }

    #[test]
    fn parse_output_handles_missing_result_non_success_and_zero_usage() {
        let missing = parse_agy_output(&s(&[
            "plain log",
            r#"{"event": "step_update", "delta": "partial"}"#,
        ]));
        assert_eq!(missing.error, MISSING_RESULT_ERROR);
        assert!(missing.usage.is_none());

        let failed = parse_agy_output(&s(&[
            r#"{"event": "result", "result": {"status": "ERROR", "error": "quota exceeded", "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}}}"#,
        ]));
        assert_eq!(failed.error, "quota exceeded");
        assert!(failed.usage.is_none());

        let unnamed_fail = parse_agy_output(&s(&[
            r#"{"event": "result", "result": {"status": "CANCELLED"}}"#,
        ]));
        assert_eq!(unnamed_fail.error, "agy result status='CANCELLED'");
    }

    #[test]
    fn managed_routing_accepts_only_consistent_stdout_init_evidence() {
        let success = r#"{"event":"result","result":{"status":"SUCCESS","response":"ok"}}"#;
        let good = r#"{"event":"init","init":{"model":"sample-high"}}"#;
        let wrong = r#"{"event":"init","init":{"model":"other-high"}}"#;
        let wrong_level = r#"{"event":"init","init":{"model":"sample-high","effort":"low"}}"#;
        let run = |init: &str| {
            classify_exit(
                0,
                &format!("{init}\n{success}"),
                wrong,
                Duration::ZERO,
                Some("sample-high"),
            )
        };
        assert_eq!(run("").unwrap().model, None);
        assert_eq!(
            run(&good.replace("sample-high", "sample"))
                .unwrap()
                .model
                .as_deref(),
            Some("sample")
        );
        assert_eq!(run(good).unwrap().model.as_deref(), Some("sample-high"));
        for init in [
            wrong.to_string(),
            format!("{wrong}\n{good}"),
            wrong_level.into(),
        ] {
            assert_eq!(run(&init).unwrap_err().message, "managed routing mismatch");
        }
    }

    #[test]
    fn classify_exit_maps_success_and_failures() {
        let ok_stdout = r#"{"event":"result","result":{"status":"SUCCESS","response":"ok","conversation_id":"c1","usage":{"input_tokens":5,"output_tokens":3}}}"#;
        let outcome = classify_exit(0, ok_stdout, "", Duration::from_millis(50), None).unwrap();
        assert_eq!(outcome.text, "ok");
        assert_eq!(outcome.native_session_id.as_deref(), Some("c1"));
        assert_eq!(outcome.exit_code, 0);

        let err_zero =
            classify_exit(0, "no json here", "", Duration::from_millis(10), None).unwrap_err();
        assert_eq!(err_zero.kind, ErrorKind::HarnessFailed);
        assert!(err_zero.message.contains(MISSING_RESULT_ERROR));

        let err_nonzero =
            classify_exit(2, "", "boom", Duration::from_millis(10), None).unwrap_err();
        assert_eq!(err_nonzero.kind, ErrorKind::HarnessFailed);
        assert!(err_nonzero.message.contains("code 2"));
    }

    #[test]
    fn appcontainer_helpers_strip_host_workdir_and_validate_paths_and_profiles() {
        let vendor = s(&[
            "agy",
            "-p=",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--model",
            "example-model",
            "--effort",
            "high",
            "--add-dir",
            "/workspace/host-dir",
        ]);
        let stripped = appcontainer_vendor_args(&vendor);
        assert_eq!(
            stripped,
            vec![
                OsString::from("-p="),
                OsString::from("--input-format"),
                OsString::from("stream-json"),
                OsString::from("--output-format"),
                OsString::from("stream-json"),
                OsString::from("--disable-slash-commands"),
                OsString::from("--model"),
                OsString::from("example-model"),
                OsString::from("--effort"),
                OsString::from("high"),
            ]
        );

        let tmp = tempfile::tempdir().unwrap();
        let custom_root = tmp.path().join("custom-ac");
        let harness = AgyHarness::new()
            .with_appcontainer_root(&custom_root)
            .with_appcontainer_test_profile("vyane.agy.test.0193c5a0-1234-7000-8000-000000000001");
        assert_eq!(harness.resolved_appcontainer_root().unwrap(), custom_root);
        assert_eq!(
            harness.resolved_appcontainer_profile().unwrap(),
            "vyane.agy.test.0193c5a0-1234-7000-8000-000000000001"
        );

        let bad_profile = AgyHarness::new().with_appcontainer_test_profile("Microsoft.Invalid");
        assert_eq!(
            bad_profile
                .resolved_appcontainer_profile()
                .unwrap_err()
                .kind,
            ErrorKind::Config
        );

        let rel_root = AgyHarness::new().with_appcontainer_root("relative/ac-root");
        assert_eq!(
            rel_root.resolved_appcontainer_root().unwrap_err().kind,
            ErrorKind::Config
        );
    }

    #[test]
    fn appcontainer_vendor_args_strips_host_add_dir_so_launcher_supplies_only_snapshot_dir() {
        use vyane_core::EnvPolicy;
        use vyane_core::target::ModelId;
        use vyane_core::task::{Effort, GenParams};

        let host_workdir = PathBuf::from("/workspace/host-project");
        let snapshot_dir = PathBuf::from("/sandbox/work/0193c5a0-1234-7000-8000-000000000001");
        let job = HarnessJob {
            prompt: "hello".into(),
            model: ModelId::new("example-model"),
            protocol: vyane_core::Protocol::OpenaiResponses,
            endpoint: None,
            params: GenParams {
                effort: Some(Effort::Medium),
                ..GenParams::default()
            },
            workdir: Some(host_workdir.clone()),
            sandbox: Sandbox::ReadOnly,
            resume: Some("conv-7".into()),
            env: EnvPolicy::scrubbed(),
            timeout: None,
            harness_lifecycle_reporter: None,
        };

        let prepared = AgyHarness::new().prepare_launch(&job).unwrap();
        let host_str = host_workdir.to_string_lossy().into_owned();
        assert_eq!(
            prepared.vendor_argv.last_chunk::<2>(),
            Some(&["--add-dir".to_owned(), host_str.clone()])
        );

        let stripped = appcontainer_vendor_args(&prepared.vendor_argv);
        assert!(!stripped.iter().any(|arg| arg == "--add-dir"));
        assert!(!stripped.iter().any(|arg| arg == "--workspace"));
        assert!(!stripped.iter().any(|arg| arg == OsStr::new(&host_str)));

        let mut child_argv = stripped;
        child_argv.push(OsString::from(vyane_win_sandbox::SNAPSHOT_DIR_ARG));
        child_argv.push(snapshot_dir.as_os_str().to_os_string());

        assert_eq!(vyane_win_sandbox::SNAPSHOT_DIR_ARG, "--add-dir");
        assert!(!child_argv.iter().any(|arg| arg == "--workspace"));
        assert!(!child_argv.iter().any(|arg| arg == OsStr::new(&host_str)));
        let add_dir_positions: Vec<usize> = child_argv
            .iter()
            .enumerate()
            .filter_map(|(idx, arg)| (arg == "--add-dir").then_some(idx))
            .collect();
        assert_eq!(add_dir_positions, vec![child_argv.len() - 2]);
        assert_eq!(
            child_argv[child_argv.len() - 1],
            snapshot_dir.as_os_str().to_os_string()
        );
    }
}
