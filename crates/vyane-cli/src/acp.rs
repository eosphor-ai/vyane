//! Agent Client Protocol stdio server.
//!
//! `vyane acp` speaks newline-delimited JSON-RPC on stdin and stdout. By
//! default it answers `initialize`, remembers `session/new` only in this
//! process, and streams one canned `session/prompt` turn: a plan, framed echo
//! chunks, and a demo tool call. `session/cancel` during that turn stops it
//! and records the cancel so an orphan-reap decision can run. Closing stdin
//! ends the process with status 0. `initialize` leaves `sessionCapabilities`
//! empty: omitted fields do not advertise support. `session/load`,
//! `session/resume`, and `session/fork` are not implemented unless the real
//! backend below is on, and then only `session/load` is implemented.
//!
//! Every gate below is opt-in. With the variables unset, `initialize`
//! advertises `loadSession: false` and `mcpCapabilities` `{http:false,sse:false}`,
//! `session/new` accepts any JSON array of servers without dialing,
//! `session/set_config_option` and `session/load` are method not found, and
//! the canned echo stream is unchanged.
//!
//! * `VYANE_ACP_PERMISSION=ask` sends `session/request_permission` and runs the
//!   canned demo tool only on an explicit allow. Any other value never asks.
//!   The real backend does not ask; it projects tool events as they arrive.
//! * `VYANE_ACP_MCP_HTTP=1` (also `true` or `yes`) advertises `http: true` and
//!   `sse: false`, validates `session/new` `mcpServers` as loopback HTTP, and
//!   dials them without blocking the read loop. The bit matches the gate in
//!   both directions.
//! * `VYANE_ACP_WARM_IDLE` as a positive millisecond count keeps one child per
//!   session and applies Keep, Recycle, and HoldForTool. Unset or empty leaves
//!   the child out. Any other value refuses to start. At most
//!   `VYANE_ACP_WARM_MAX` children stay active (default 32). A non-positive or
//!   non-numeric maximum refuses to start.
//! * `VYANE_ACP_JOB=0` stops only the direct child when a cancel reaps orphans.
//!   Every other value, including unset, closes the job tree.
//! * `VYANE_ACP_CONFIG=1` (also `true` or `yes`) accepts `session/set_config_option`
//!   for `model`, `thought_level`, and `mode` and stores the value on the session.
//!   A stored `model` is the real backend's target for later prompts.
//! * `VYANE_ACP_REAL=1` (also `true` or `yes`) or `VYANE_ACP_BACKEND=service`
//!   turns on the real backend. `session/prompt` then streams harness events
//!   as `session/update` notifications instead of the canned echo, and
//!   `initialize` advertises `loadSession: true`. `session/load` reattaches a
//!   session created in this process. An unknown id is an error and does not
//!   create a session. Unset, `stub`, and `echo` keep the canned path.
//!   `VYANE_ACP_TARGET` selects the service target (default `auto`).
//! * `VYANE_ACP_SESSION_STORE=1` (also `true` or `yes`), together with the real
//!   backend, also resolves `session/load` through the local session store
//!   when the id is not already in this process. The store is not opened
//!   otherwise.
//!
//! `--stub` selects the canned stub explicitly and is the default when neither
//! `--harness` nor a real-backend environment gate is set. The canned path does
//! not load configuration files, read credentials, dispatch a target, call a
//! model, or create a state database.
//!
//! Production CLI flags:
//!
//! * `--harness <id|auto>` activates the real execution backend against one
//!   explicit CLI harness (`claude-code`, `codex-cli`, `codex-app-server`,
//!   `cursor-cli`, `grok-build`, `kimi-code`, `codebuddy`, `opencode`, `agy`)
//!   or automatic routing (`auto`), derives `initialize` capabilities and
//!   `session/new` `configOptions` from [`vyane_core::HarnessCapabilities`],
//!   enables `session/set_config_option`, and tracks per-session
//!   `native_session_id` across turns for native resume on turn 2+.
//! * `--model <id>` sets the default model override for new sessions.
//! * `--sandbox <read-only|write|full>` sets the workspace sandbox tier ceiling
//!   (session `mode` changes can narrow within the chosen harness's supported
//!   sandboxes, never escalate above this ceiling).
//! * `--permission <ask|deny|auto>` overrides `VYANE_ACP_PERMISSION`. Interactive
//!   `ask` and explicit `deny` are currently enforced only in `--stub` mode; real
//!   backends fail closed unless `--permission` is omitted or `auto`.
//!
//! Framing: inbound NDJSON lines are bounded to [`MAX_MESSAGE_BYTES`] (1 MiB).
//! An oversized single line is drained in constant memory and answered with a
//! JSON-RPC error without terminating the stdio server loop.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;
use vyane_core::proc::{OrphanReapPolicy, reap_orphan_descendants};
use vyane_core::{
    ALL_CLI_HARNESSES, CancellationToken, Effort, HarnessKind, HarnessStreamEvent, RunStatus,
    Sandbox, project_session_update,
};
use vyane_kernel::StreamDispatchEvent;
use vyane_kernel::warm_session::{
    InstantClock, SessionIdleAction, WARM_IDLE_ENV, WarmIdleBudget, WarmSessionError,
    WarmSessionManager,
};
use vyane_protocol::{
    AcpMcpBridge, AcpMcpBridgeError, AcpMcpCapabilities, mcp_http_enabled,
    mcp_http_enabled_from_env_value,
};
use vyane_service::{DispatchParams, HarnessStreamParams, StoragePaths, VyaneService};

use crate::cli::AcpArgs;

#[cfg(windows)]
use vyane_core::proc::JobObject;
#[cfg(test)]
use vyane_kernel::warm_session::ManualClock;

#[path = "acp_permission.rs"]
mod acp_permission;

use acp_permission::{Decision, PendingPermission, PermissionRequest, Policy, ToolCall};

const JSONRPC: &str = "2.0";
const PROTOCOL_VERSION: u64 = 1;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL_ERROR: i64 = -32603;
const MCP_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
const CONFIG_ENV: &str = "VYANE_ACP_CONFIG";
const REAL_ENV: &str = "VYANE_ACP_REAL";
const BACKEND_ENV: &str = "VYANE_ACP_BACKEND";
const TARGET_ENV: &str = "VYANE_ACP_TARGET";
const SESSION_STORE_ENV: &str = "VYANE_ACP_SESSION_STORE";
const WARM_MAX_ENV: &str = "VYANE_ACP_WARM_MAX";
const MODEL_VALUE_MAX: usize = 128;
/// Active warm children allowed when `VYANE_ACP_WARM_MAX` is unset.
const DEFAULT_WARM_ACTIVE_MAX: usize = 32;
/// Largest `VYANE_ACP_WARM_MAX` that is accepted. Above this the process refuses to start.
const WARM_MAX_LIMIT: usize = 4096;
const DEFAULT_TARGET: &str = "auto";

/// Gap between streamed frames so a cancel can land before the turn ends.
const STREAM_STEP: Duration = Duration::from_millis(30);
/// After the last frame, wait briefly so a late cancel still resolves this prompt.
const SETTLE: Duration = Duration::from_millis(250);
const RAW_INPUT_CHARS: usize = 200;

const ECHO_LEAD: &str = "Vyane ACP M1 stub agent — ";
const ECHO_NOTICE: &str = "this is a canned turn (no model was dispatched). ";
const ECHO_SAID: &str = "You said: ";
const EMPTY_PROMPT: &str = "(empty prompt)";
const TOOL_CALL_ID: &str = "tc-stub-echo";
const TOOL_TITLE: &str = "stub.echo";
const TOOL_KIND: &str = "other";
const TOOL_RESULT: &str = "stub tool ok";

const PLAN_RECEIVE: &str = "Receive the prompt";
const PLAN_STREAM: &str = "Stream a canned echo turn";
const PLAN_STOP: &str = "Return a stopReason";

struct Shell {
    initialized: bool,
    sessions: HashMap<String, SessionState>,
    inflight: Option<Inflight>,
    permission: Policy,
    pending_permission: Option<PendingPermission>,
    mcp_http: bool,
    warm: WarmSlot,
    /// Active warm children. Cancel and idle recycle release a slot.
    warm_active: usize,
    warm_max: usize,
    job_policy: OrphanReapPolicy,
    config_enabled: bool,
    /// True when `--harness` was passed via CLI so `session/set_config_option`
    /// returns full ACP `configOptions` descriptors instead of the legacy
    /// `{id, value}` stub response.
    structured_config: bool,
    /// `None` keeps the canned echo turn.
    runner: Option<Arc<dyn PromptRunner>>,
    /// True only when `runner` is set. `initialize` advertises the same bit.
    load_session: bool,
    default_target: String,
    harness_kind: Option<HarnessKind>,
    default_model: Option<String>,
    default_sandbox: Sandbox,
    catalog: Option<Arc<dyn SessionCatalog>>,
}

struct SessionState {
    cwd: String,
    cancels: u64,
    config: BTreeMap<String, String>,
    /// Native harness session handle returned by the latest completed turn for
    /// this ACP session; forwarded as `resume` on turn 2+.
    native_session_id: Option<String>,
    /// Initialized loopback clients stay with the session. Nothing in this
    /// stub calls them again after `session/new`.
    #[allow(dead_code)]
    bridge: Option<AcpMcpBridge>,
    direct_exited: bool,
    active_processes: u32,
    job_closed: bool,
    #[cfg(test)]
    force_active: Option<u32>,
    #[cfg(windows)]
    job: Option<JobObject>,
}

impl SessionState {
    fn new(cwd: impl Into<String>, bridge: Option<AcpMcpBridge>) -> Self {
        Self {
            cwd: cwd.into(),
            cancels: 0,
            config: BTreeMap::new(),
            native_session_id: None,
            bridge,
            direct_exited: false,
            active_processes: 0,
            job_closed: false,
            #[cfg(test)]
            force_active: None,
            #[cfg(windows)]
            job: None,
        }
    }
}

/// Opt-in switches read once when the process starts.
struct Gates {
    permission: Policy,
    mcp_http: bool,
    /// `None` keeps warm sessions off. `Some` is a positive millisecond budget.
    warm_ms: Option<f64>,
    warm_max: usize,
    job: OrphanReapPolicy,
    config: bool,
    structured_config: bool,
    default_model: Option<String>,
    default_sandbox: Sandbox,
    execution: ExecutionMode,
}

enum ExecutionMode {
    Stub,
    Real {
        runner: Arc<dyn PromptRunner>,
        catalog: Option<Arc<dyn SessionCatalog>>,
        target: String,
        harness: Option<HarnessKind>,
    },
}

impl Gates {
    fn from_args_and_env(config_path: Option<PathBuf>, args: &AcpArgs) -> Result<Self> {
        let warm = WarmIdleBudget::parse(std::env::var(WARM_IDLE_ENV).ok().as_deref())
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let warm_ms = match warm {
            WarmIdleBudget::KeepUntilClosed => None,
            WarmIdleBudget::Milliseconds(millis) => Some(millis),
        };
        let warm_max = parse_warm_max(std::env::var(WARM_MAX_ENV).ok().as_deref())
            .map_err(|error| anyhow::anyhow!(error))?;
        let default_sandbox = args.sandbox.map(Sandbox::from).unwrap_or(Sandbox::ReadOnly);
        let default_model = match args.model.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.len() > MODEL_VALUE_MAX
                    || trimmed.chars().any(char::is_control)
                {
                    anyhow::bail!(
                        "--model must be a non-empty string up to {MODEL_VALUE_MAX} bytes without control characters"
                    );
                }
                Some(trimmed.to_string())
            }
            None => None,
        };

        let (execution, config, structured_config) =
            if let Some(raw_harness) = args.harness.as_deref() {
                let trimmed = raw_harness.trim();
                let catalog = flag_enabled(std::env::var(SESSION_STORE_ENV).ok().as_deref())
                    .then(|| Arc::new(ServiceCatalog) as Arc<dyn SessionCatalog>);
                let runner = Arc::new(ServiceRunner::new(config_path));
                if trimmed.eq_ignore_ascii_case("auto") {
                    (
                        ExecutionMode::Real {
                            runner,
                            catalog,
                            target: DEFAULT_TARGET.to_string(),
                            harness: None,
                        },
                        true,
                        true,
                    )
                } else {
                    let kind = HarnessKind::from(trimmed);
                    if !kind.is_known_cli() {
                        anyhow::bail!(
                            "unknown --harness `{trimmed}`; expected `auto` or one of: {}",
                            ALL_CLI_HARNESSES.join(", ")
                        );
                    }
                    let caps = kind.capabilities();
                    if !caps.supports_sandbox(default_sandbox) {
                        let supported: Vec<&str> = caps
                            .supported_sandboxes
                            .iter()
                            .map(|s| s.as_str())
                            .collect();
                        anyhow::bail!(
                            "harness `{}` does not support `{}` sandbox (supported: {})",
                            kind,
                            default_sandbox,
                            supported.join(", ")
                        );
                    }
                    (
                        ExecutionMode::Real {
                            runner,
                            catalog,
                            target: trimmed.to_string(),
                            harness: Some(kind),
                        },
                        true,
                        true,
                    )
                }
            } else {
                let execution = if args.stub {
                    ExecutionMode::Stub
                } else {
                    execution_from_env(config_path)?
                };
                let config = flag_enabled(std::env::var(CONFIG_ENV).ok().as_deref());
                (execution, config, false)
            };

        if matches!(execution, ExecutionMode::Real { .. }) {
            let env_mode = std::env::var(acp_permission::MODE_VAR).ok();
            Policy::validate_for_real_backend(args.permission, env_mode.as_deref())
                .map_err(|message| anyhow::anyhow!("{message}"))?;
        }

        Ok(Self {
            permission: Policy::from_cli_or_env(args.permission),
            mcp_http: mcp_http_enabled(),
            warm_ms,
            warm_max,
            job: OrphanReapPolicy::from_env(),
            config,
            structured_config,
            default_model,
            default_sandbox,
            execution,
        })
    }

    #[cfg(test)]
    fn closed() -> Self {
        Self {
            permission: Policy::deny(),
            mcp_http: false,
            warm_ms: None,
            warm_max: DEFAULT_WARM_ACTIVE_MAX,
            job: OrphanReapPolicy::job_tree(),
            config: false,
            structured_config: false,
            default_model: None,
            default_sandbox: Sandbox::ReadOnly,
            execution: ExecutionMode::Stub,
        }
    }

    #[cfg(test)]
    fn real(runner: Arc<dyn PromptRunner>, catalog: Option<Arc<dyn SessionCatalog>>) -> Self {
        Self {
            permission: Policy::deny(),
            mcp_http: false,
            warm_ms: None,
            warm_max: DEFAULT_WARM_ACTIVE_MAX,
            job: OrphanReapPolicy::job_tree(),
            config: false,
            structured_config: false,
            default_model: None,
            default_sandbox: Sandbox::ReadOnly,
            execution: ExecutionMode::Real {
                runner,
                catalog,
                target: DEFAULT_TARGET.to_string(),
                harness: None,
            },
        }
    }

    #[cfg(test)]
    fn real_harness(
        harness: HarnessKind,
        model: Option<String>,
        sandbox: Sandbox,
        runner: Arc<dyn PromptRunner>,
    ) -> Self {
        Self {
            permission: Policy::deny(),
            mcp_http: false,
            warm_ms: None,
            warm_max: DEFAULT_WARM_ACTIVE_MAX,
            job: OrphanReapPolicy::job_tree(),
            config: true,
            structured_config: true,
            default_model: model,
            default_sandbox: sandbox,
            execution: ExecutionMode::Real {
                runner,
                catalog: None,
                target: harness.as_str().to_string(),
                harness: Some(harness),
            },
        }
    }
}

enum WarmSlot {
    Off,
    Live(WarmSessionManager<InstantClock>),
    #[cfg(test)]
    Manual(WarmSessionManager<ManualClock>),
}

impl WarmSlot {
    fn from_budget(warm_ms: Option<f64>) -> Self {
        match warm_ms {
            Some(millis) => Self::Live(WarmSessionManager::new(
                WarmIdleBudget::Milliseconds(millis),
                InstantClock::new(),
            )),
            None => Self::Off,
        }
    }

    fn is_enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl Shell {
    fn from_gates(gates: Gates) -> Self {
        let (runner, load_session, catalog, default_target, harness_kind) = match gates.execution {
            ExecutionMode::Stub => (None, false, None, DEFAULT_TARGET.to_string(), None),
            ExecutionMode::Real {
                runner,
                catalog,
                target,
                harness,
            } => (Some(runner), true, catalog, target, harness),
        };
        Self {
            initialized: false,
            sessions: HashMap::new(),
            inflight: None,
            permission: gates.permission,
            pending_permission: None,
            mcp_http: gates.mcp_http,
            warm: WarmSlot::from_budget(gates.warm_ms),
            warm_active: 0,
            warm_max: gates.warm_max,
            job_policy: gates.job,
            config_enabled: gates.config,
            structured_config: gates.structured_config,
            runner,
            load_session,
            default_target,
            harness_kind,
            default_model: gates.default_model,
            default_sandbox: gates.default_sandbox,
            catalog,
        }
    }
}

struct Inflight {
    request_id: Value,
    session_id: String,
    gate: CancelGate,
}

#[derive(Clone)]
struct CancelGate {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelGate {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }

    fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Returns whether the turn is cancelled. A cancel already set, or one that
    /// arrives during `delay`, completes immediately.
    async fn pause(&self, delay: Duration) -> bool {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        // Register the waiter before reading the flag so a cancel in between
        // cannot be missed. `notify_waiters` does not store a permit.
        if notified.as_mut().enable() || self.is_cancelled() {
            return true;
        }
        tokio::select! {
            biased;
            _ = &mut notified => true,
            _ = tokio::time::sleep(delay) => self.is_cancelled(),
        }
    }
}

/// One real prompt. The canned turn does not use this.
///
/// The session id stays in the shell. Projection writes it onto each
/// `session/update`, and the service stream rejects a bound session.
struct PromptJob {
    cwd: String,
    prompt: String,
    target: String,
    harness: Option<HarnessKind>,
    model: Option<String>,
    sandbox: Sandbox,
    effort: Option<Effort>,
    resume: Option<String>,
    cancel: CancelGate,
}

/// How a real prompt finished. `Failed` carries no backend text.
enum PromptEnd {
    Completed { native_session_id: Option<String> },
    Cancelled,
    Failed,
}

enum TurnStop {
    Reason {
        stop_reason: &'static str,
        native_session_id: Option<String>,
    },
    Failed,
}

/// Live harness events from a real prompt. Sending is non-blocking.
#[derive(Clone)]
struct EventSink {
    tx: mpsc::UnboundedSender<HarnessStreamEvent>,
}

impl EventSink {
    fn emit(&self, event: HarnessStreamEvent) -> bool {
        self.tx.send(event).is_ok()
    }
}

/// Streams one prompt as [`HarnessStreamEvent`]s. Tests inject a fake. The
/// process default is [`ServiceRunner`], which dispatches through the service.
#[async_trait]
trait PromptRunner: Send + Sync {
    async fn execute(&self, job: PromptJob, sink: EventSink) -> PromptEnd;
}

/// Resolves a session id that this process did not create. `None` is an
/// unknown session. Errors from the store are also `None`, so a lookup cannot
/// copy a path or a store message onto stdout.
#[async_trait]
trait SessionCatalog: Send + Sync {
    async fn find(&self, session_id: String) -> Option<String>;
}

struct ServiceRunner {
    config_path: Option<PathBuf>,
}

impl ServiceRunner {
    fn new(config_path: Option<PathBuf>) -> Self {
        Self { config_path }
    }
}

#[async_trait]
impl PromptRunner for ServiceRunner {
    async fn execute(&self, job: PromptJob, sink: EventSink) -> PromptEnd {
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let gate = job.cancel.clone();
        let watcher = AbortOnDrop(tokio::spawn(async move {
            // A long wait returns early when the gate flips, so cancel is not polled.
            let _ = gate.pause(Duration::from_secs(24 * 60 * 60)).await;
            token.cancel();
        }));
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        let service = match VyaneService::load(self.config_path.as_deref()) {
            Ok(service) => service,
            Err(_) => {
                drop(watcher);
                return PromptEnd::Failed;
            }
        };
        if let Some(harness) = job.harness {
            let params = HarnessStreamParams {
                harness,
                task: job.prompt,
                model: job.model,
                workdir: Some(PathBuf::from(&job.cwd)),
                sandbox: job.sandbox,
                resume: job.resume,
                system: None,
                effort: job.effort,
                timeout_secs: None,
                labels: Vec::new(),
            };
            let outcome = service
                .dispatch_harness_stream(params, cancel, move |event| {
                    let _ = sink.emit(event);
                })
                .await;
            drop(watcher);
            if job.cancel.is_cancelled() {
                return PromptEnd::Cancelled;
            }
            return match outcome {
                Ok(result) if result.record.status == RunStatus::Success => PromptEnd::Completed {
                    native_session_id: result.native_session_id,
                },
                Ok(result) if result.record.status == RunStatus::Cancelled => PromptEnd::Cancelled,
                Ok(_) | Err(_) => PromptEnd::Failed,
            };
        }

        let target = job.model.filter(|m| !m.is_empty()).unwrap_or(job.target);
        let resume = (job.sandbox == Sandbox::ReadOnly)
            .then_some(job.resume)
            .flatten();
        let params = DispatchParams {
            task: job.prompt,
            target,
            harness: None,
            model: None,
            workdir: Some(PathBuf::from(&job.cwd)),
            sandbox: Some(job.sandbox),
            session: None,
            system: None,
            timeout_secs: None,
            labels: Vec::new(),
            effort: None,
        };
        let outcome = service
            .dispatch_stream_with_resume(params, resume, cancel, move |event| {
                let _ = sink.emit(harness_from_stream(event));
            })
            .await;
        drop(watcher);
        if job.cancel.is_cancelled() {
            return PromptEnd::Cancelled;
        }
        match outcome {
            Ok(Some(result)) if result.record.status == RunStatus::Success => {
                PromptEnd::Completed {
                    native_session_id: result.native_session_id,
                }
            }
            Ok(Some(result)) if result.record.status == RunStatus::Cancelled => {
                PromptEnd::Cancelled
            }
            Ok(None) => PromptEnd::Completed {
                native_session_id: None,
            },
            Ok(Some(_)) | Err(_) => PromptEnd::Failed,
        }
    }
}

struct ServiceCatalog;

#[async_trait]
impl SessionCatalog for ServiceCatalog {
    async fn find(&self, session_id: String) -> Option<String> {
        let paths = StoragePaths::resolve().ok()?;
        let service = VyaneService::from_local_storage(paths).ok()?;
        match service.session(&session_id).await {
            Ok(Some(view)) if view.session_id == session_id => Some(view.session_id),
            _ => None,
        }
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Ids for one turn. A tool result reuses the id of the latest unmatched use
/// of the same name, so the update refers to that call.
#[derive(Default)]
struct ToolCalls {
    next: u64,
    open: Vec<(String, String)>,
}

impl ToolCalls {
    fn begin(&mut self, name: &str) -> String {
        self.next = self.next.saturating_add(1);
        let id = format!("tc-{}", self.next);
        self.open.push((name.to_string(), id.clone()));
        id
    }

    fn finish(&mut self, name: &str) -> String {
        if let Some(index) = self
            .open
            .iter()
            .rposition(|(open_name, _)| open_name == name)
        {
            return self.open.remove(index).1;
        }
        if let Some((_, id)) = self.open.pop() {
            return id;
        }
        self.next = self.next.saturating_add(1);
        format!("tc-{}", self.next)
    }
}

fn harness_from_stream(event: StreamDispatchEvent) -> HarnessStreamEvent {
    match event {
        StreamDispatchEvent::Delta(text) => HarnessStreamEvent::Delta(text),
        StreamDispatchEvent::ReasoningDelta(text) => HarnessStreamEvent::ReasoningDelta(text),
        StreamDispatchEvent::ToolUse { name, summary } => {
            HarnessStreamEvent::ToolUse { name, summary }
        }
        StreamDispatchEvent::ToolResult {
            name,
            summary,
            is_error,
        } => HarnessStreamEvent::ToolResult {
            name,
            summary,
            is_error,
        },
    }
}

fn project_event(
    session_id: &str,
    event: &HarnessStreamEvent,
    tools: &mut ToolCalls,
) -> Option<Value> {
    let tool_call_id = match event {
        HarnessStreamEvent::ToolUse { name, .. } => tools.begin(name),
        HarnessStreamEvent::ToolResult { name, .. } => tools.finish(name),
        HarnessStreamEvent::Delta(_)
        | HarnessStreamEvent::ReasoningDelta(_)
        | HarnessStreamEvent::Plan { .. } => String::new(),
    };
    project_session_update(session_id, event, &tool_call_id)
}

struct Fail {
    code: i64,
    message: Cow<'static, str>,
}

impl Fail {
    fn not_found() -> Self {
        Self {
            code: METHOD_NOT_FOUND,
            message: Cow::Borrowed("method not found"),
        }
    }

    fn request(message: &'static str) -> Self {
        Self {
            code: INVALID_REQUEST,
            message: Cow::Borrowed(message),
        }
    }

    fn params(message: &'static str) -> Self {
        Self {
            code: INVALID_PARAMS,
            message: Cow::Borrowed(message),
        }
    }

    fn params_owned(message: String) -> Self {
        Self {
            code: INVALID_PARAMS,
            message: Cow::Owned(message),
        }
    }

    fn response(self, id: Value) -> Value {
        error_response(id, self.code, self.message.as_ref())
    }
}

#[derive(Debug)]
enum Step {
    Messages(Vec<Value>),
    Prompt {
        id: Value,
        session_id: String,
        text: String,
    },
    Cancel {
        session_id: String,
        messages: Vec<Value>,
    },
    Dial {
        id: Value,
        session_id: String,
        cwd: String,
        bridge: AcpMcpBridge,
    },
    Load {
        id: Value,
        session_id: String,
        cwd: String,
    },
}

enum TurnMsg {
    Frame(Value),
    Finished {
        id: Value,
        stop_reason: &'static str,
        native_session_id: Option<String>,
    },
    Failed {
        id: Value,
    },
    Permission(PermissionRequest),
}

struct DialDone {
    id: Value,
    session_id: String,
    cwd: String,
    result: std::result::Result<AcpMcpBridge, Fail>,
}

struct DialPump {
    tx: mpsc::UnboundedSender<DialDone>,
    tasks: Vec<AbortOnDrop>,
}

/// Where a turn sends its `session/request_permission` request, and how long
/// it waits for the answer.
struct Ask<'a> {
    timeout: Duration,
    tx: &'a mpsc::UnboundedSender<TurnMsg>,
}

struct AbortOnDrop(JoinHandle<()>);

impl AbortOnDrop {
    fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Start the ACP stdio server with parsed CLI flags and environment gates.
pub async fn run(config_path: Option<PathBuf>, args: AcpArgs) -> Result<ExitCode> {
    let gates = Gates::from_args_and_env(config_path, &args)?;
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_with(stdin, stdout, gates).await?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
async fn serve<R, W>(reader: R, writer: W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    serve_with(reader, writer, Gates::closed()).await
}

enum InboundFrame {
    Line(String),
    Oversized,
    InvalidUtf8,
    Eof,
}

async fn serve_with<R, W>(mut reader: R, mut writer: W, gates: Gates) -> io::Result<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (in_tx, mut in_rx) = mpsc::unbounded_channel();
    // The reader task owns the byte buffer. Cancelling a read from `select`
    // would drop a partial line, so inbound messages arrive only as whole lines.
    // Oversized or invalid-UTF-8 single frames are drained and reported as
    // recoverable framing errors so the stdio loop stays alive.
    let reader_task = AbortOnDrop(tokio::spawn(async move {
        loop {
            let incoming = read_frame(&mut reader).await;
            let stop = matches!(incoming, Ok(InboundFrame::Eof) | Err(_));
            if in_tx.send(incoming).is_err() {
                break;
            }
            if stop {
                break;
            }
        }
    }));
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel();
    // Keep the frame channel open between turns so `recv` waits instead of
    // returning `None` while no prompt is running.
    let _keep_frames = frame_tx.clone();

    let mut shell = Shell::from_gates(gates);
    let mut turn_task: Option<AbortOnDrop> = None;
    let (dial_tx, mut dial_rx) = mpsc::unbounded_channel();
    let mut dials = DialPump {
        tx: dial_tx,
        tasks: Vec::new(),
    };
    let outcome = loop {
        tokio::select! {
            biased;
            frame = frame_rx.recv() => {
                match frame {
                    Some(TurnMsg::Frame(value)) => {
                        warm_note_frame(&mut shell, &value);
                        write_message(&mut writer, &value).await?;
                    }
                    Some(TurnMsg::Finished {
                        id,
                        stop_reason,
                        native_session_id,
                    }) => {
                        if finish_inflight(&mut shell, &id, native_session_id) {
                            write_message(
                                &mut writer,
                                &success(id, json!({ "stopReason": stop_reason })),
                            )
                            .await?;
                        }
                    }
                    Some(TurnMsg::Failed { id }) if finish_inflight(&mut shell, &id, None) => {
                        write_message(
                            &mut writer,
                            &error_response(id, INTERNAL_ERROR, "prompt failed"),
                        )
                        .await?;
                    }
                    Some(TurnMsg::Permission(request)) if shell.inflight.is_some() => {
                        let (frame, pending) = request.into_parts();
                        shell.pending_permission = Some(pending);
                        write_message(&mut writer, &frame).await?;
                    }
                    Some(TurnMsg::Permission(_) | TurnMsg::Failed { .. }) | None => {}
                }
            }
            dialed = dial_rx.recv() => {
                if let Some(done) = dialed {
                    reap_dials(&mut dials.tasks);
                    finish_dial(&mut shell, &mut writer, done).await?;
                }
            }
            incoming = in_rx.recv() => {
                match incoming {
                    Some(Ok(InboundFrame::Line(line))) => {
                        handle_line(
                            &mut shell,
                            &line,
                            &frame_tx,
                            &mut turn_task,
                            &mut dials,
                            &mut writer,
                        )
                        .await?;
                    }
                    Some(Ok(InboundFrame::Oversized)) => {
                        write_message(
                            &mut writer,
                            &error_response(
                                Value::Null,
                                INVALID_REQUEST,
                                "ACP message exceeds maximum frame size",
                            ),
                        )
                        .await?;
                    }
                    Some(Ok(InboundFrame::InvalidUtf8)) => {
                        write_message(
                            &mut writer,
                            &error_response(Value::Null, PARSE_ERROR, "invalid UTF-8 frame"),
                        )
                        .await?;
                    }
                    Some(Ok(InboundFrame::Eof)) => break Ok(()),
                    Some(Err(error)) => break Err(error),
                    None => {
                        break Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ACP reader stopped",
                        ));
                    }
                }
            }
        }
    };
    drop(reader_task);
    drop(turn_task);
    drop(dials);
    outcome
}

fn finish_inflight(shell: &mut Shell, id: &Value, native_session_id: Option<String>) -> bool {
    let Some(inflight) = shell.inflight.as_ref() else {
        return false;
    };
    if &inflight.request_id != id {
        return false;
    }
    let session_id = inflight.session_id.clone();
    shell.inflight = None;
    shell.pending_permission = None;
    if let Some(native_id) = native_session_id.filter(|id| !id.trim().is_empty())
        && let Some(session) = shell.sessions.get_mut(&session_id)
    {
        session.native_session_id = Some(native_id);
    }
    warm_finish_turn(shell, &session_id);
    true
}

async fn handle_line<W>(
    shell: &mut Shell,
    line: &str,
    frame_tx: &mpsc::UnboundedSender<TurnMsg>,
    turn_task: &mut Option<AbortOnDrop>,
    dials: &mut DialPump,
    writer: &mut W,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if acp_permission::route_response(&mut shell.pending_permission, line) {
        return Ok(());
    }
    match step(shell, line) {
        Step::Messages(messages) => write_messages(writer, &messages).await,
        Step::Cancel {
            session_id,
            messages,
        } => {
            if let Some(inflight) = &shell.inflight
                && inflight.session_id == session_id
            {
                inflight.gate.cancel();
            }
            note_cancel(shell, &session_id);
            write_messages(writer, &messages).await
        }
        Step::Dial {
            id,
            session_id,
            cwd,
            bridge,
        } => {
            // Dialing stays off the read loop. Frames and later requests proceed
            // while `initialize_all` waits on the servers.
            start_dial(dials, id, session_id, cwd, bridge);
            Ok(())
        }
        Step::Load {
            id,
            session_id,
            cwd,
        } => load_from_catalog(shell, writer, id, session_id, cwd).await,
        Step::Prompt {
            id,
            session_id,
            text,
        } => {
            if shell.inflight.is_some() {
                return write_message(writer, &Fail::request("prompt in progress").response(id))
                    .await;
            }
            start_turn(shell, frame_tx, turn_task, id, session_id, text);
            Ok(())
        }
    }
}

fn start_turn(
    shell: &mut Shell,
    frame_tx: &mpsc::UnboundedSender<TurnMsg>,
    turn_task: &mut Option<AbortOnDrop>,
    id: Value,
    session_id: String,
    text: String,
) {
    warm_begin_prompt(shell, &session_id, &text);
    let gate = CancelGate::new();
    shell.inflight = Some(Inflight {
        request_id: id.clone(),
        session_id: session_id.clone(),
        gate: gate.clone(),
    });
    let tx = frame_tx.clone();
    if let Some(runner) = shell.runner.clone() {
        let cwd = shell
            .sessions
            .get(&session_id)
            .map(|session| session.cwd.clone())
            .unwrap_or_default();
        let target = prompt_target(shell, &session_id);
        let harness = shell.harness_kind.clone();
        let model = prompt_model(shell, &session_id);
        let sandbox = prompt_sandbox(shell, &session_id);
        let effort = prompt_effort(shell, &session_id);
        let resume = prompt_resume(shell, &session_id);
        let job = PromptJob {
            cwd,
            prompt: text,
            target,
            harness,
            model,
            sandbox,
            effort,
            resume,
            cancel: gate.clone(),
        };
        *turn_task = Some(AbortOnDrop(tokio::spawn(async move {
            let stop = drive_real_turn(runner, session_id, job, gate, |frame| {
                tx.send(TurnMsg::Frame(frame)).is_ok()
            })
            .await;
            let message = match stop {
                TurnStop::Reason {
                    stop_reason,
                    native_session_id,
                } => TurnMsg::Finished {
                    id,
                    stop_reason,
                    native_session_id,
                },
                TurnStop::Failed => TurnMsg::Failed { id },
            };
            let _ = tx.send(message);
        })));
        return;
    }
    let ask_timeout = shell.permission.asks().then(|| shell.permission.timeout());
    *turn_task = Some(AbortOnDrop(tokio::spawn(async move {
        let ask = ask_timeout.map(|timeout| Ask { timeout, tx: &tx });
        let stop_reason = drive_stub_turn(&session_id, &text, &gate, ask, |frame| {
            tx.send(TurnMsg::Frame(frame)).is_ok()
        })
        .await;
        let _ = tx.send(TurnMsg::Finished {
            id,
            stop_reason,
            native_session_id: None,
        });
    })));
}

async fn drive_real_turn(
    runner: Arc<dyn PromptRunner>,
    session_id: String,
    job: PromptJob,
    gate: CancelGate,
    mut emit: impl FnMut(Value) -> bool,
) -> TurnStop {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let run = runner.execute(job, EventSink { tx });
    tokio::pin!(run);
    let mut tools = ToolCalls::default();
    let mut end: Option<PromptEnd> = None;
    loop {
        tokio::select! {
            biased;
            event = rx.recv() => {
                match event {
                    Some(event) => {
                        if !forward_event(&session_id, &event, &gate, &mut tools, &mut emit) {
                            return TurnStop::Reason {
                                stop_reason: "cancelled",
                                native_session_id: None,
                            };
                        }
                    }
                    None => {
                        if end.is_none() {
                            end = Some(run.await);
                        }
                        break;
                    }
                }
            }
            result = &mut run, if end.is_none() => {
                end = Some(result);
            }
        }
        if end.is_some() && rx.is_empty() {
            break;
        }
    }
    while let Ok(event) = rx.try_recv() {
        if !forward_event(&session_id, &event, &gate, &mut tools, &mut emit) {
            return TurnStop::Reason {
                stop_reason: "cancelled",
                native_session_id: None,
            };
        }
    }
    match end {
        Some(PromptEnd::Cancelled) => TurnStop::Reason {
            stop_reason: "cancelled",
            native_session_id: None,
        },
        Some(PromptEnd::Completed { .. }) if gate.is_cancelled() => TurnStop::Reason {
            stop_reason: "cancelled",
            native_session_id: None,
        },
        Some(PromptEnd::Completed { native_session_id }) => TurnStop::Reason {
            stop_reason: "end_turn",
            native_session_id,
        },
        Some(PromptEnd::Failed) if gate.is_cancelled() => TurnStop::Reason {
            stop_reason: "cancelled",
            native_session_id: None,
        },
        Some(PromptEnd::Failed) | None => TurnStop::Failed,
    }
}

fn forward_event(
    session_id: &str,
    event: &HarnessStreamEvent,
    gate: &CancelGate,
    tools: &mut ToolCalls,
    emit: &mut impl FnMut(Value) -> bool,
) -> bool {
    if gate.is_cancelled() {
        return false;
    }
    match project_event(session_id, event, tools) {
        Some(frame) => emit(frame),
        None => true,
    }
}

fn prompt_target(shell: &Shell, session_id: &str) -> String {
    if let Some(model) = shell
        .sessions
        .get(session_id)
        .and_then(|session| session.config.get("model"))
        && !model.is_empty()
    {
        return model.clone();
    }
    shell.default_target.clone()
}

fn prompt_model(shell: &Shell, session_id: &str) -> Option<String> {
    if let Some(model) = shell
        .sessions
        .get(session_id)
        .and_then(|session| session.config.get("model"))
        && !model.is_empty()
    {
        return Some(model.clone());
    }
    shell.default_model.clone()
}

fn prompt_sandbox(shell: &Shell, session_id: &str) -> Sandbox {
    let candidate = match shell
        .sessions
        .get(session_id)
        .and_then(|session| session.config.get("mode"))
        .map(String::as_str)
    {
        Some(mode) => sandbox_for_mode(mode, shell.default_sandbox),
        None => shell.default_sandbox,
    };
    if candidate.is_within(shell.default_sandbox) {
        candidate
    } else {
        shell.default_sandbox
    }
}

fn sandbox_for_mode(mode: &str, default_sandbox: Sandbox) -> Sandbox {
    match mode {
        "ask" | "plan" | "architect" => Sandbox::ReadOnly,
        "code" => {
            if default_sandbox == Sandbox::Full {
                Sandbox::Full
            } else {
                Sandbox::Write
            }
        }
        _ => default_sandbox,
    }
}

fn default_mode_for_sandbox(sandbox: Sandbox) -> &'static str {
    match sandbox {
        Sandbox::ReadOnly => "ask",
        Sandbox::Write | Sandbox::Full => "code",
    }
}

fn prompt_effort(shell: &Shell, session_id: &str) -> Option<Effort> {
    match shell
        .sessions
        .get(session_id)
        .and_then(|session| session.config.get("thought_level"))
        .map(String::as_str)
    {
        Some("low") => Some(Effort::Low),
        Some("medium") => Some(Effort::Medium),
        Some("high") => Some(Effort::High),
        _ => None,
    }
}

fn prompt_resume(shell: &Shell, session_id: &str) -> Option<String> {
    let native_id = shell
        .sessions
        .get(session_id)
        .and_then(|session| session.native_session_id.as_ref())?;
    if let Some(kind) = &shell.harness_kind
        && !kind.capabilities().native_resume
    {
        return None;
    }
    Some(native_id.clone())
}

async fn drive_stub_turn(
    session_id: &str,
    text: &str,
    gate: &CancelGate,
    ask: Option<Ask<'_>>,
    mut emit: impl FnMut(Value) -> bool,
) -> &'static str {
    if gate.is_cancelled() {
        return "cancelled";
    }
    if !emit(session_update(session_id, plan_body())) {
        return "cancelled";
    }
    for chunk in echo_chunks(text) {
        if gate.is_cancelled() {
            return "cancelled";
        }
        if !emit(session_update(session_id, message_chunk(&chunk))) {
            return "cancelled";
        }
        if gate.pause(STREAM_STEP).await {
            return "cancelled";
        }
    }
    if let Some(ask) = ask {
        let tool = ToolCall {
            id: TOOL_CALL_ID,
            title: TOOL_TITLE,
            kind: TOOL_KIND,
            prompt: text,
        };
        let decision = acp_permission::request(session_id, &tool, ask.timeout, gate, |request| {
            ask.tx.send(TurnMsg::Permission(request)).is_ok()
        })
        .await;
        match decision {
            Decision::Allow => {}
            Decision::Cancelled => return "cancelled",
            Decision::Deny(reason) => {
                let denied = acp_permission::denied_update(session_id, &tool, reason);
                return if emit(denied) {
                    "end_turn"
                } else {
                    "cancelled"
                };
            }
        }
    }
    if gate.is_cancelled() || !emit(session_update(session_id, tool_start(text))) {
        return "cancelled";
    }
    if gate.pause(STREAM_STEP).await {
        return "cancelled";
    }
    if !emit(session_update(session_id, tool_done())) {
        return "cancelled";
    }
    if gate.pause(SETTLE).await {
        return "cancelled";
    }
    "end_turn"
}

fn echo_chunks(text: &str) -> Vec<String> {
    let cleaned = text.trim();
    let body = if cleaned.is_empty() {
        EMPTY_PROMPT
    } else {
        cleaned
    };
    vec![
        ECHO_LEAD.to_string(),
        ECHO_NOTICE.to_string(),
        ECHO_SAID.to_string(),
        body.to_string(),
    ]
}

fn raw_prompt(text: &str) -> String {
    text.trim().chars().take(RAW_INPUT_CHARS).collect()
}

fn plan_body() -> Value {
    json!({
        "sessionUpdate": "plan",
        "entries": [
            plan_entry(PLAN_RECEIVE, "completed"),
            plan_entry(PLAN_STREAM, "in_progress"),
            plan_entry(PLAN_STOP, "pending")
        ]
    })
}

fn plan_entry(content: &str, status: &str) -> Value {
    json!({
        "content": content,
        "priority": "medium",
        "status": status
    })
}

fn message_chunk(text: &str) -> Value {
    json!({
        "sessionUpdate": "agent_message_chunk",
        "content": { "type": "text", "text": text }
    })
}

fn tool_start(text: &str) -> Value {
    json!({
        "sessionUpdate": "tool_call",
        "toolCallId": TOOL_CALL_ID,
        "title": TOOL_TITLE,
        "kind": TOOL_KIND,
        "status": "in_progress",
        "rawInput": { "prompt": raw_prompt(text) }
    })
}

fn tool_done() -> Value {
    json!({
        "sessionUpdate": "tool_call_update",
        "toolCallId": TOOL_CALL_ID,
        "status": "completed",
        "content": [{
            "type": "content",
            "content": { "type": "text", "text": TOOL_RESULT }
        }]
    })
}

fn session_update(session_id: &str, update: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC,
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": update
        }
    })
}

#[cfg(test)]
fn stub_frames(session_id: &str, text: &str) -> Vec<Value> {
    let mut frames = vec![session_update(session_id, plan_body())];
    for chunk in echo_chunks(text) {
        frames.push(session_update(session_id, message_chunk(&chunk)));
    }
    frames.push(session_update(session_id, tool_start(text)));
    frames.push(session_update(session_id, tool_done()));
    frames
}

/// Read one newline-delimited frame with bounded memory.
///
/// Any single frame longer than [`MAX_MESSAGE_BYTES`] is drained in constant
/// memory up to its newline delimiter (or EOF) and returned as
/// [`InboundFrame::Oversized`] so the stdio server loop can emit a JSON-RPC
/// error and continue serving later frames instead of crashing or OOMing.
async fn read_frame<R>(reader: &mut R) -> io::Result<InboundFrame>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if oversized {
                return Ok(InboundFrame::Oversized);
            }
            if buf.is_empty() {
                return Ok(InboundFrame::Eof);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unterminated ACP message",
            ));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if oversized {
            reader.consume(take);
            if newline.is_some() {
                return Ok(InboundFrame::Oversized);
            }
            continue;
        }
        if buf.len().saturating_add(take) > MAX_MESSAGE_BYTES {
            buf.clear();
            buf.shrink_to(0);
            oversized = true;
            reader.consume(take);
            if newline.is_some() {
                return Ok(InboundFrame::Oversized);
            }
            continue;
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(line) => Ok(InboundFrame::Line(line)),
        Err(_) => Ok(InboundFrame::InvalidUtf8),
    }
}

#[cfg(test)]
async fn read_message<R>(reader: &mut R) -> io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    match read_frame(reader).await? {
        InboundFrame::Line(line) => Ok(Some(line)),
        InboundFrame::Eof => Ok(None),
        InboundFrame::Oversized => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACP message exceeds 1 MiB",
        )),
        InboundFrame::InvalidUtf8 => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ACP message is not UTF-8",
        )),
    }
}

fn step(shell: &mut Shell, line: &str) -> Step {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Step::Messages(Vec::new());
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(_) => {
            return Step::Messages(vec![error_response(
                Value::Null,
                PARSE_ERROR,
                "parse error",
            )]);
        }
    };
    let Some(object) = value.as_object() else {
        return Step::Messages(vec![error_response(
            Value::Null,
            INVALID_REQUEST,
            "invalid request",
        )]);
    };
    let has_id = object.contains_key("id");
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC) {
        if has_id {
            return Step::Messages(vec![error_response(id, INVALID_REQUEST, "invalid request")]);
        }
        return Step::Messages(Vec::new());
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        if has_id {
            return Step::Messages(vec![error_response(id, INVALID_REQUEST, "invalid request")]);
        }
        return Step::Messages(Vec::new());
    };
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    if !has_id {
        if method == "session/cancel"
            && let Ok(session_id) = cancel(shell, &params)
        {
            return Step::Cancel {
                session_id,
                messages: Vec::new(),
            };
        }
        return Step::Messages(Vec::new());
    }
    match method {
        "initialize" => Step::Messages(result_messages(id, on_initialize(shell, &params))),
        "session/new" => prepare_new_session(shell, id, &params),
        "session/prompt" => match prepare_prompt(shell, &params) {
            Ok((session_id, text)) => Step::Prompt {
                id,
                session_id,
                text,
            },
            Err(fail) => Step::Messages(vec![fail.response(id)]),
        },
        "session/load" => prepare_load(shell, id, &params),
        "session/cancel" => match cancel(shell, &params) {
            Ok(session_id) => Step::Cancel {
                session_id,
                messages: vec![success(id, json!({}))],
            },
            Err(fail) => Step::Messages(vec![fail.response(id)]),
        },
        "session/set_config_option" if shell.config_enabled => {
            Step::Messages(result_messages(id, on_set_config(shell, &params)))
        }
        // Includes session/resume, session/fork, session/load while the real
        // backend is off, and session/set_config_option while VYANE_ACP_CONFIG
        // is off. Do not create a session or start a turn.
        _ => Step::Messages(vec![Fail::not_found().response(id)]),
    }
}

fn result_messages(id: Value, result: Result<Value, Fail>) -> Vec<Value> {
    match result {
        Ok(result) => vec![success(id, result)],
        Err(fail) => vec![fail.response(id)],
    }
}

fn on_initialize(shell: &mut Shell, params: &Value) -> Result<Value, Fail> {
    let params = params_object(params)?;
    let version = params
        .get("protocolVersion")
        .ok_or(Fail::params("invalid params"))?;
    if json_u64(version).is_none() {
        return Err(Fail::params("invalid params"));
    }
    if let Some(capabilities) = params.get("clientCapabilities")
        && !capabilities.is_null()
        && !capabilities.is_object()
    {
        return Err(Fail::params("invalid params"));
    }
    shell.initialized = true;
    Ok(initialize_result(
        shell.mcp_http,
        shell.load_session,
        shell.harness_kind.as_ref(),
    ))
}

fn initialize_result(
    mcp_http: bool,
    load_session: bool,
    harness_kind: Option<&HarnessKind>,
) -> Value {
    // The advertised bits match real capabilities honestly. When an explicit
    // harness is active, `promptCapabilities.image` and `mcpCapabilities.http`
    // are bounded by that harness's declarative `HarnessCapabilities`.
    let caps = harness_kind.map(HarnessKind::capabilities);
    let effective_mcp_http = match caps {
        Some(harness_caps) => mcp_http && harness_caps.mcp_http,
        None => mcp_http,
    };
    let image_input = caps.is_some_and(|harness_caps| harness_caps.image_input);
    let mcp = AcpMcpCapabilities::with_http(effective_mcp_http).to_json();
    debug_assert_eq!(mcp["http"], json!(effective_mcp_http));
    debug_assert_eq!(mcp["sse"], json!(false));
    let mut result = json!({
        "protocolVersion": PROTOCOL_VERSION,
        "agentCapabilities": {
            "loadSession": load_session,
            "promptCapabilities": {
                "image": image_input,
                "audio": false,
                "embeddedContext": false
            },
            "mcpCapabilities": mcp,
            "sessionCapabilities": {}
        },
        "authMethods": [],
        "agentInfo": {
            "name": "vyane",
            "version": env!("CARGO_PKG_VERSION")
        }
    });
    if let (Some(kind), Some(harness_caps)) = (harness_kind, caps) {
        let sandboxes: Vec<&str> = harness_caps
            .supported_sandboxes
            .iter()
            .map(|sandbox| sandbox.as_str())
            .collect();
        result["_meta"] = json!({
            "vyane": {
                "harness": kind.as_str(),
                "streaming": harness_caps.streaming,
                "nativeResume": harness_caps.native_resume,
                "supportedSandboxes": sandboxes,
                "reasoningEffort": harness_caps.reasoning_effort()
            }
        });
    }
    result
}

fn prepare_new_session(shell: &mut Shell, id: Value, params: &Value) -> Step {
    match begin_session(shell, params) {
        Ok(BegunSession::Ready(result)) => Step::Messages(vec![success(id, result)]),
        Ok(BegunSession::Dial {
            session_id,
            cwd,
            bridge,
        }) => Step::Dial {
            id,
            session_id,
            cwd,
            bridge,
        },
        Err(fail) => Step::Messages(vec![fail.response(id)]),
    }
}

enum BegunSession {
    Ready(Value),
    Dial {
        session_id: String,
        cwd: String,
        bridge: AcpMcpBridge,
    },
}

fn begin_session(shell: &mut Shell, params: &Value) -> Result<BegunSession, Fail> {
    if !shell.initialized {
        return Err(Fail::request("initialize required"));
    }
    let params = params_object(params)?;
    let cwd = params
        .get("cwd")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid params"))?;
    if cwd.is_empty() {
        return Err(Fail::params("invalid params"));
    }
    let servers = params
        .get("mcpServers")
        .ok_or(Fail::params("invalid params"))?;
    if !shell.mcp_http {
        // The gate is off: any JSON array is accepted and nothing is dialed,
        // including the historical `{name, command}` entries.
        if !servers.is_array() {
            return Err(Fail::params("invalid params"));
        }
        let session_id = Uuid::now_v7().to_string();
        return admit_session(shell, session_id, cwd.to_string(), None).map(BegunSession::Ready);
    }
    match AcpMcpBridge::for_session_new_with_enabled(true, servers, MCP_HTTP_TIMEOUT) {
        Ok(None) => {
            let session_id = Uuid::now_v7().to_string();
            admit_session(shell, session_id, cwd.to_string(), None).map(BegunSession::Ready)
        }
        Ok(Some(bridge)) => {
            let session_id = Uuid::now_v7().to_string();
            Ok(BegunSession::Dial {
                session_id,
                cwd: cwd.to_string(),
                bridge,
            })
        }
        Err(error) => Err(bridge_failure(&error)),
    }
}

fn admit_session(
    shell: &mut Shell,
    session_id: String,
    cwd: String,
    bridge: Option<AcpMcpBridge>,
) -> Result<Value, Fail> {
    let _ = shell
        .sessions
        .insert(session_id.clone(), SessionState::new(cwd, bridge));
    if let Err(fail) = open_warm(shell, &session_id) {
        let _ = shell.sessions.remove(&session_id);
        return Err(fail);
    }
    if shell.config_enabled {
        let options = shell
            .sessions
            .get(&session_id)
            .map(|session| session_config_options(shell, session))
            .unwrap_or_default();
        return Ok(json!({
            "sessionId": session_id,
            "configOptions": options
        }));
    }
    Ok(json!({ "sessionId": session_id }))
}

fn start_dial(
    dials: &mut DialPump,
    id: Value,
    session_id: String,
    cwd: String,
    bridge: AcpMcpBridge,
) {
    let tx = dials.tx.clone();
    dials.tasks.push(AbortOnDrop(tokio::spawn(async move {
        let result = match bridge.initialize_all().await {
            Ok(_) => Ok(bridge),
            Err(error) => Err(bridge_failure(&error)),
        };
        let _ = tx.send(DialDone {
            id,
            session_id,
            cwd,
            result,
        });
    })));
}

fn reap_dials(tasks: &mut Vec<AbortOnDrop>) {
    tasks.retain(|task| !task.is_finished());
}

async fn finish_dial<W>(shell: &mut Shell, writer: &mut W, done: DialDone) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let response = match done.result {
        Err(fail) => fail.response(done.id),
        Ok(bridge) => match admit_session(shell, done.session_id, done.cwd, Some(bridge)) {
            Ok(result) => success(done.id, result),
            Err(fail) => fail.response(done.id),
        },
    };
    write_message(writer, &response).await
}

fn prepare_load(shell: &Shell, id: Value, params: &Value) -> Step {
    if !shell.load_session {
        return Step::Messages(vec![Fail::not_found().response(id)]);
    }
    if !shell.initialized {
        return Step::Messages(vec![Fail::request("initialize required").response(id)]);
    }
    let Ok(params) = params_object(params) else {
        return Step::Messages(vec![Fail::params("invalid params").response(id)]);
    };
    let Some(session_id) = params.get("sessionId").and_then(Value::as_str) else {
        return Step::Messages(vec![Fail::params("invalid params").response(id)]);
    };
    if session_id.is_empty() {
        return Step::Messages(vec![Fail::params("invalid params").response(id)]);
    }
    let Some(cwd) = params.get("cwd").and_then(Value::as_str) else {
        return Step::Messages(vec![Fail::params("invalid params").response(id)]);
    };
    if cwd.is_empty() {
        return Step::Messages(vec![Fail::params("invalid params").response(id)]);
    }
    match params.get("mcpServers") {
        Some(servers) if servers.is_array() => {}
        _ => return Step::Messages(vec![Fail::params("invalid params").response(id)]),
    }
    if shell.sessions.contains_key(session_id) {
        return Step::Messages(result_messages(
            id,
            load_known(shell, session_id, cwd).map(|session_id| json!({ "sessionId": session_id })),
        ));
    }
    if shell.catalog.is_some() {
        return Step::Load {
            id,
            session_id: session_id.to_string(),
            cwd: cwd.to_string(),
        };
    }
    Step::Messages(vec![Fail::params("unknown session").response(id)])
}

fn load_known(shell: &Shell, session_id: &str, cwd: &str) -> Result<String, Fail> {
    let Some(session) = shell.sessions.get(session_id) else {
        return Err(Fail::params("unknown session"));
    };
    if session.cwd != cwd {
        return Err(Fail::params("invalid params"));
    }
    Ok(session_id.to_string())
}

async fn load_from_catalog<W>(
    shell: &mut Shell,
    writer: &mut W,
    id: Value,
    session_id: String,
    cwd: String,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let found = match &shell.catalog {
        Some(catalog) => catalog.find(session_id.clone()).await,
        None => None,
    };
    let response = if found.as_deref() != Some(session_id.as_str()) {
        Fail::params("unknown session").response(id)
    } else if shell.sessions.contains_key(&session_id) {
        match load_known(shell, &session_id, &cwd) {
            Ok(session_id) => success(id, json!({ "sessionId": session_id })),
            Err(fail) => fail.response(id),
        }
    } else {
        match admit_session(shell, session_id, cwd, None) {
            Ok(result) => success(id, result),
            Err(fail) => fail.response(id),
        }
    };
    write_message(writer, &response).await
}

fn bridge_failure(error: &AcpMcpBridgeError) -> Fail {
    // `Display` names the failure class and server index only.
    Fail::params_owned(error.to_string())
}

fn on_set_config(shell: &mut Shell, params: &Value) -> Result<Value, Fail> {
    if !shell.initialized {
        return Err(Fail::request("initialize required"));
    }
    let params = params_object(params)?;
    let session_id = params
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid params"))?;
    if !shell.sessions.contains_key(session_id) {
        return Err(Fail::params("unknown session"));
    }
    let config_id = params
        .get("configId")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid params"))?;
    let value = params
        .get("value")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid config value"))?;
    validate_config_value_for_shell(shell, config_id, value)?;
    let Some(session) = shell.sessions.get_mut(session_id) else {
        return Err(Fail::params("unknown session"));
    };
    session
        .config
        .insert(config_id.to_string(), value.to_string());
    if shell.structured_config {
        let session = &shell.sessions[session_id];
        return Ok(json!({ "configOptions": session_config_options(shell, session) }));
    }
    Ok(stored_config(&shell.sessions[session_id].config))
}

fn mode_allowed_for_shell(shell: &Shell, mode: &str) -> bool {
    if !matches!(mode, "ask" | "code" | "plan" | "architect") {
        return false;
    }
    let target_sandbox = sandbox_for_mode(mode, shell.default_sandbox);
    if !target_sandbox.is_within(shell.default_sandbox) {
        return false;
    }
    shell
        .harness_kind
        .as_ref()
        .is_none_or(|kind| kind.capabilities().supports_sandbox(target_sandbox))
}

fn validate_config_value_for_shell(
    shell: &Shell,
    config_id: &str,
    value: &str,
) -> Result<(), Fail> {
    let caps = shell.harness_kind.as_ref().map(HarnessKind::capabilities);
    let accepted = match config_id {
        "model" => {
            !value.is_empty()
                && value.len() <= MODEL_VALUE_MAX
                && value.trim() == value
                && !value.chars().any(char::is_control)
        }
        "thought_level" => {
            if let Some(harness_caps) = caps
                && !harness_caps.reasoning_effort()
            {
                return Err(Fail::params("unknown config option"));
            }
            matches!(value, "low" | "medium" | "high")
        }
        "mode" => mode_allowed_for_shell(shell, value),
        _ => return Err(Fail::params("unknown config option")),
    };
    if accepted {
        Ok(())
    } else {
        Err(Fail::params("invalid config value"))
    }
}

fn session_config_options(shell: &Shell, session: &SessionState) -> Vec<Value> {
    let caps = shell.harness_kind.as_ref().map(HarnessKind::capabilities);
    let current_mode = session
        .config
        .get("mode")
        .map(String::as_str)
        .unwrap_or_else(|| default_mode_for_sandbox(shell.default_sandbox));
    let mut mode_choices = Vec::new();
    for (mode_id, label) in [
        ("ask", "Ask (read-only)"),
        ("code", "Code (edit workspace)"),
        ("plan", "Plan (read-only)"),
        ("architect", "Architect (read-only)"),
    ] {
        if mode_allowed_for_shell(shell, mode_id) {
            mode_choices.push(json!({ "value": mode_id, "name": label }));
        }
    }

    let current_model = session
        .config
        .get("model")
        .cloned()
        .or_else(|| shell.default_model.clone())
        .unwrap_or_default();
    let model_choices = if current_model.is_empty() {
        Vec::new()
    } else {
        vec![json!({ "value": current_model, "name": current_model })]
    };

    let mut options = vec![
        json!({
            "id": "mode",
            "name": "Mode",
            "category": "mode",
            "type": "select",
            "currentValue": current_mode,
            "value": current_mode,
            "options": mode_choices,
        }),
        json!({
            "id": "model",
            "name": "Model",
            "category": "model",
            "type": "select",
            "currentValue": current_model,
            "value": current_model,
            "options": model_choices,
        }),
    ];

    if caps.is_none_or(|harness_caps| harness_caps.reasoning_effort()) {
        let current_thought = session
            .config
            .get("thought_level")
            .map(String::as_str)
            .unwrap_or("medium");
        options.push(json!({
            "id": "thought_level",
            "name": "Thought Level",
            "category": "thought_level",
            "type": "select",
            "currentValue": current_thought,
            "value": current_thought,
            "options": [
                { "value": "low", "name": "Low" },
                { "value": "medium", "name": "Medium" },
                { "value": "high", "name": "High" }
            ],
        }));
    }

    options
}

fn stored_config(config: &BTreeMap<String, String>) -> Value {
    let options: Vec<Value> = config
        .iter()
        .map(|(id, value)| json!({ "id": id, "value": value }))
        .collect();
    json!({ "configOptions": options })
}

fn prepare_prompt(shell: &Shell, params: &Value) -> Result<(String, String), Fail> {
    if !shell.initialized {
        return Err(Fail::request("initialize required"));
    }
    let params = params_object(params)?;
    let session_id = params
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid params"))?;
    if !shell.sessions.contains_key(session_id) {
        return Err(Fail::params("unknown session"));
    }
    let blocks = params
        .get("prompt")
        .and_then(Value::as_array)
        .ok_or(Fail::params("invalid params"))?;
    let text = echo_text(blocks)?;
    Ok((session_id.to_string(), text))
}

fn cancel(shell: &Shell, params: &Value) -> Result<String, Fail> {
    if !shell.initialized {
        return Err(Fail::request("initialize required"));
    }
    let params = params_object(params)?;
    let session_id = params
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or(Fail::params("invalid params"))?;
    if !shell.sessions.contains_key(session_id) {
        return Err(Fail::params("unknown session"));
    }
    Ok(session_id.to_string())
}

fn flag_enabled(value: Option<&str>) -> bool {
    mcp_http_enabled_from_env_value(value)
}

fn execution_from_env(config_path: Option<PathBuf>) -> Result<ExecutionMode> {
    let real = std::env::var(REAL_ENV).ok();
    let backend = std::env::var(BACKEND_ENV).ok();
    let real_on = parse_real_flag(real.as_deref()).map_err(|error| anyhow::anyhow!(error))?;
    let service = parse_backend(backend.as_deref()).map_err(|error| anyhow::anyhow!(error))?;
    if !real_on && !service {
        return Ok(ExecutionMode::Stub);
    }
    let target = std::env::var(TARGET_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_TARGET.to_string());
    let catalog = flag_enabled(std::env::var(SESSION_STORE_ENV).ok().as_deref())
        .then(|| Arc::new(ServiceCatalog) as Arc<dyn SessionCatalog>);
    Ok(ExecutionMode::Real {
        runner: Arc::new(ServiceRunner::new(config_path)),
        catalog,
        target,
        harness: None,
    })
}

fn parse_real_flag(value: Option<&str>) -> std::result::Result<bool, &'static str> {
    let Some(raw) = value else {
        return Ok(false);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    if flag_enabled(Some(trimmed)) {
        return Ok(true);
    }
    if trimmed == "0" || trimmed.eq_ignore_ascii_case("false") || trimmed.eq_ignore_ascii_case("no")
    {
        return Ok(false);
    }
    Err("VYANE_ACP_REAL must be unset or one of 1, true, yes, 0, false, no")
}

fn parse_backend(value: Option<&str>) -> std::result::Result<bool, &'static str> {
    let Some(raw) = value else {
        return Ok(false);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("stub")
        || trimmed.eq_ignore_ascii_case("echo")
    {
        return Ok(false);
    }
    if trimmed.eq_ignore_ascii_case("service") {
        return Ok(true);
    }
    Err("VYANE_ACP_BACKEND must be unset, stub, echo, or service")
}

fn parse_warm_max(value: Option<&str>) -> std::result::Result<usize, &'static str> {
    let Some(raw) = value else {
        return Ok(DEFAULT_WARM_ACTIVE_MAX);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_WARM_ACTIVE_MAX);
    }
    match trimmed.parse::<usize>() {
        Ok(parsed) if (1..=WARM_MAX_LIMIT).contains(&parsed) => Ok(parsed),
        _ => Err("VYANE_ACP_WARM_MAX must be unset or a positive integer up to 4096"),
    }
}

enum DirectStop {
    Stopped,
    Absent,
    Failed,
}

fn note_cancel(shell: &mut Shell, session_id: &str) {
    let direct_exited = match stop_direct_child(shell, session_id) {
        DirectStop::Stopped | DirectStop::Absent => true,
        DirectStop::Failed => false,
    };
    let policy = shell.job_policy;
    let Some(session) = shell.sessions.get_mut(session_id) else {
        return;
    };
    session.cancels = session.cancels.saturating_add(1);
    session.direct_exited = direct_exited;
    let active = observed_active(session);
    let mut close_job = false;
    let _outcome = reap_orphan_descendants(policy, direct_exited, active, || close_job = true);
    if close_job {
        session.job_closed = true;
        #[cfg(windows)]
        if let Some(job) = session.job.take() {
            job.close();
        }
    }
}

fn observed_active(session: &SessionState) -> u32 {
    #[cfg(test)]
    if let Some(count) = session.force_active {
        return count;
    }
    #[cfg(windows)]
    if let Some(job) = &session.job
        && let Ok(count) = job.active_processes()
    {
        return count;
    }
    session.active_processes
}

fn stop_direct_child(shell: &mut Shell, key: &str) -> DirectStop {
    if !shell.warm.is_enabled() {
        return DirectStop::Absent;
    }
    match close_warm(&mut shell.warm, key) {
        Ok(()) => {
            release_warm(shell);
            DirectStop::Stopped
        }
        Err(WarmSessionError::NotOpen { .. }) => DirectStop::Absent,
        Err(_) => DirectStop::Failed,
    }
}

fn release_warm(shell: &mut Shell) {
    shell.warm_active = shell.warm_active.saturating_sub(1);
}

fn open_warm(shell: &mut Shell, key: &str) -> Result<(), Fail> {
    if !shell.warm.is_enabled() {
        return Ok(());
    }
    if shell.warm_active >= shell.warm_max {
        return Err(Fail::request("warm session limit reached"));
    }
    #[cfg(windows)]
    let job = JobObject::new().ok();
    let opened = {
        #[cfg(windows)]
        {
            open_sleeper(&mut shell.warm, key, job.as_ref())
        }
        #[cfg(not(windows))]
        {
            open_sleeper(&mut shell.warm, key)
        }
    };
    if opened.is_err() {
        return Err(Fail::request("warm session could not start"));
    }
    #[cfg(windows)]
    if let Some(session) = shell.sessions.get_mut(key) {
        session.job = job;
    }
    shell.warm_active = shell.warm_active.saturating_add(1);
    Ok(())
}

fn warm_begin_prompt(shell: &mut Shell, key: &str, text: &str) {
    if !shell.warm.is_enabled() {
        return;
    }
    // Recycle reaps the child inside the poll. A replacement is opened below.
    let _ = take_recycle(shell, key);
    if !warm_running(&mut shell.warm, key) {
        let _ = open_warm(shell, key);
    }
    let _ = submit_warm(&mut shell.warm, key, text);
}

fn take_recycle(shell: &mut Shell, key: &str) -> bool {
    match poll_warm(&mut shell.warm, key) {
        Ok(poll) if poll.action == SessionIdleAction::Recycle => {
            release_warm(shell);
            true
        }
        _ => false,
    }
}

fn warm_note_frame(shell: &mut Shell, frame: &Value) {
    if !shell.warm.is_enabled() {
        return;
    }
    let Some(session_id) = frame["params"]["sessionId"].as_str() else {
        return;
    };
    let update = &frame["params"]["update"];
    let in_flight = match update["sessionUpdate"].as_str() {
        Some("tool_call") => update["status"].as_str() == Some("in_progress"),
        Some("tool_call_update") => false,
        _ => return,
    };
    let _ = set_warm_tool(&mut shell.warm, session_id, in_flight);
}

fn warm_finish_turn(shell: &mut Shell, key: &str) {
    if !shell.warm.is_enabled() {
        return;
    }
    let _ = set_warm_tool(&mut shell.warm, key, false);
    let _ = finish_warm(&mut shell.warm, key);
    let _ = take_recycle(shell, key);
}

fn open_sleeper(
    slot: &mut WarmSlot,
    key: &str,
    #[cfg(windows)] job: Option<&JobObject>,
) -> Result<(), WarmSessionError> {
    match slot {
        WarmSlot::Off => Ok(()),
        WarmSlot::Live(manager) => {
            let _pid = manager.open_with(key, || {
                spawn_sleeper(
                    #[cfg(windows)]
                    job,
                )
            })?;
            Ok(())
        }
        #[cfg(test)]
        WarmSlot::Manual(manager) => {
            let _pid = manager.open_with(key, || {
                spawn_sleeper(
                    #[cfg(windows)]
                    job,
                )
            })?;
            Ok(())
        }
    }
}

fn spawn_sleeper(#[cfg(windows)] job: Option<&JobObject>) -> io::Result<std::process::Child> {
    let mut command = sleeper_command();
    let child = command.spawn()?;
    #[cfg(windows)]
    if let Some(job) = job {
        use std::os::windows::io::AsRawHandle;
        // A host that already put this process in a job can refuse assignment.
        // The child still belongs to the warm manager, which stops it directly.
        let _ = job.assign(child.as_raw_handle());
    }
    Ok(child)
}

fn sleeper_command() -> Command {
    #[cfg(unix)]
    {
        let mut command = Command::new("sleep");
        command.arg("120");
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ping = std::path::PathBuf::from(root)
            .join("System32")
            .join("ping.exe");
        let mut command = Command::new(ping);
        command
            .args(["-n", "120", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        command
    }
    #[cfg(not(any(unix, windows)))]
    {
        compile_error!("ACP warm sessions spawn a child on Unix or Windows");
    }
}

fn poll_warm(
    slot: &mut WarmSlot,
    key: &str,
) -> Result<vyane_kernel::warm_session::IdlePoll, WarmSessionError> {
    match slot {
        WarmSlot::Off => Err(WarmSessionError::NotOpen {
            key: key.to_owned(),
        }),
        WarmSlot::Live(manager) => manager.poll_idle(key),
        #[cfg(test)]
        WarmSlot::Manual(manager) => manager.poll_idle(key),
    }
}

fn submit_warm(slot: &mut WarmSlot, key: &str, text: &str) -> Result<(), WarmSessionError> {
    match slot {
        WarmSlot::Off => Ok(()),
        WarmSlot::Live(manager) => {
            let _placement = manager.submit_prompt(key, text)?;
            Ok(())
        }
        #[cfg(test)]
        WarmSlot::Manual(manager) => {
            let _placement = manager.submit_prompt(key, text)?;
            Ok(())
        }
    }
}

fn set_warm_tool(slot: &mut WarmSlot, key: &str, in_flight: bool) -> Result<(), WarmSessionError> {
    match slot {
        WarmSlot::Off => Ok(()),
        WarmSlot::Live(manager) => manager.set_tool_in_flight(key, in_flight),
        #[cfg(test)]
        WarmSlot::Manual(manager) => manager.set_tool_in_flight(key, in_flight),
    }
}

fn finish_warm(slot: &mut WarmSlot, key: &str) -> Result<(), WarmSessionError> {
    match slot {
        WarmSlot::Off => Ok(()),
        WarmSlot::Live(manager) => {
            let _advance = manager.finish_prompt(key)?;
            Ok(())
        }
        #[cfg(test)]
        WarmSlot::Manual(manager) => {
            let _advance = manager.finish_prompt(key)?;
            Ok(())
        }
    }
}

fn close_warm(slot: &mut WarmSlot, key: &str) -> Result<(), WarmSessionError> {
    match slot {
        WarmSlot::Off => Err(WarmSessionError::NotOpen {
            key: key.to_owned(),
        }),
        WarmSlot::Live(manager) => {
            let _status = manager.close(key)?;
            Ok(())
        }
        #[cfg(test)]
        WarmSlot::Manual(manager) => {
            let _status = manager.close(key)?;
            Ok(())
        }
    }
}

fn warm_running(slot: &mut WarmSlot, key: &str) -> bool {
    match slot {
        WarmSlot::Off => false,
        WarmSlot::Live(manager) => manager.is_child_running(key).unwrap_or(false),
        #[cfg(test)]
        WarmSlot::Manual(manager) => manager.is_child_running(key).unwrap_or(false),
    }
}

/// Concatenate `text` blocks in order. Resource blocks are accepted and not
/// opened. Any other block is rejected because this shell does not advertise
/// image, audio, or embedded-context prompt capabilities.
fn echo_text(blocks: &[Value]) -> Result<String, Fail> {
    let mut text = String::new();
    for block in blocks {
        let Some(object) = block.as_object() else {
            return Err(Fail::params("invalid content block"));
        };
        match object.get("type").and_then(Value::as_str) {
            Some("text") => {
                let piece = object
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or(Fail::params("invalid content block"))?;
                text.push_str(piece);
            }
            Some("resource" | "resource_link") => {}
            Some(_) | None => return Err(Fail::params("unsupported content block")),
        }
    }
    Ok(text)
}

fn params_object(params: &Value) -> Result<&Map<String, Value>, Fail> {
    params.as_object().ok_or(Fail::params("invalid params"))
}

fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64()
}

fn success(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC,
        "id": id,
        "result": result
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": JSONRPC,
        "id": id,
        "error": { "code": code, "message": message }
    })
}

async fn write_messages<W>(writer: &mut W, messages: &[Value]) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    for message in messages {
        write_message(writer, message).await?;
    }
    Ok(())
}

async fn write_message<W>(writer: &mut W, message: &Value) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut line = serde_json::to_vec(message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    line.push(b'\n');
    writer.write_all(&line).await?;
    writer.flush().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::{
        CancelGate, ECHO_LEAD, ECHO_NOTICE, ECHO_SAID, EMPTY_PROMPT, MAX_MESSAGE_BYTES,
        PLAN_RECEIVE, PLAN_STOP, PLAN_STREAM, Shell, Step, TOOL_CALL_ID, TOOL_RESULT, TOOL_TITLE,
        drive_stub_turn, echo_chunks, read_message, serve, step, stub_frames, tool_start,
    };

    fn shell() -> Shell {
        Shell::from_gates(super::Gates::closed())
    }

    fn messages(shell: &mut Shell, message: serde_json::Value) -> Vec<serde_json::Value> {
        match step(shell, &message.to_string()) {
            Step::Messages(messages) => messages,
            Step::Cancel { messages, .. } => messages,
            Step::Prompt { .. } | Step::Dial { .. } | Step::Load { .. } => {
                panic!("expected an immediate reply")
            }
        }
    }

    fn initialize(shell: &mut Shell) -> Vec<serde_json::Value> {
        messages(
            shell,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": { "name": "fixture", "version": "0" }
                }
            }),
        )
    }

    fn new_session(shell: &mut Shell) -> String {
        let response = messages(
            shell,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        assert_eq!(response.len(), 1);
        response[0]["result"]["sessionId"]
            .as_str()
            .expect("session id")
            .to_string()
    }

    fn prompt_step(
        shell: &mut Shell,
        session_id: &str,
        blocks: serde_json::Value,
    ) -> (serde_json::Value, String, String) {
        match step(
            shell,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": { "sessionId": session_id, "prompt": blocks }
            })
            .to_string(),
        ) {
            Step::Prompt {
                id,
                session_id,
                text,
            } => (id, session_id, text),
            Step::Messages(messages) => panic!("prompt failed: {messages:?}"),
            Step::Cancel { .. } | Step::Dial { .. } | Step::Load { .. } => {
                panic!("prompt was classified as cancel")
            }
        }
    }

    async fn read_json<R>(reader: &mut R) -> serde_json::Value
    where
        R: AsyncBufReadExt + Unpin,
    {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("timed out")
            .expect("read");
        assert!(n > 0, "stdout closed before a JSON-RPC message");
        serde_json::from_str(line.trim()).expect("json")
    }

    struct Client {
        writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    }

    async fn with_server() -> (Client, tokio::task::JoinHandle<std::io::Result<()>>) {
        let (agent, client) = tokio::io::duplex(64 * 1024);
        let (agent_read, agent_write) = tokio::io::split(agent);
        let server =
            tokio::spawn(async move { serve(BufReader::new(agent_read), agent_write).await });
        let (client_read, client_write) = tokio::io::split(client);
        (
            Client {
                writer: client_write,
                reader: BufReader::new(client_read),
            },
            server,
        )
    }

    async fn send(client: &mut Client, message: &serde_json::Value) {
        let mut line = serde_json::to_vec(message).expect("json");
        line.push(b'\n');
        client.writer.write_all(&line).await.expect("write");
        client.writer.flush().await.expect("flush");
    }

    async fn open_session(client: &mut Client) -> String {
        send(
            client,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
        )
        .await;
        let init = read_json(&mut client.reader).await;
        assert_eq!(init["result"]["protocolVersion"], 1);
        send(
            client,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        )
        .await;
        let created = read_json(&mut client.reader).await;
        created["result"]["sessionId"]
            .as_str()
            .expect("session id")
            .to_string()
    }

    async fn read_until_id(
        client: &mut Client,
        id: i64,
    ) -> (Vec<serde_json::Value>, serde_json::Value) {
        let mut updates = Vec::new();
        loop {
            let message = read_json(&mut client.reader).await;
            if message.get("id").is_some() {
                assert_eq!(message["id"], id);
                return (updates, message);
            }
            updates.push(message);
            assert!(updates.len() < 20, "too many updates: {updates:?}");
        }
    }

    #[test]
    fn initialize_negotiates_version_one_without_session_load() {
        let mut shell = shell();
        let response = initialize(&mut shell);
        assert_eq!(response.len(), 1);
        assert_eq!(response[0]["id"], 1);
        assert_eq!(response[0]["result"]["protocolVersion"], 1);
        assert_eq!(response[0]["result"]["agentInfo"]["name"], "vyane");
        assert_eq!(
            response[0]["result"]["agentInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            response[0]["result"]["agentCapabilities"]["loadSession"],
            false
        );
        let session = &response[0]["result"]["agentCapabilities"]["sessionCapabilities"];
        assert_eq!(session, &json!({}));
        for key in ["resume", "fork", "close", "delete"] {
            assert!(
                session.get(key).is_none_or(serde_json::Value::is_null),
                "{key} advertises support"
            );
        }
        assert_eq!(
            response[0]["result"]["agentCapabilities"]["mcpCapabilities"],
            json!({ "http": false, "sse": false })
        );
        assert_eq!(response[0]["result"]["authMethods"], json!([]));
        assert!(response[0].get("error").is_none());

        let negotiated = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": "later",
                "method": "initialize",
                "params": { "protocolVersion": 9 }
            }),
        );
        assert_eq!(negotiated[0]["id"], "later");
        assert_eq!(negotiated[0]["result"]["protocolVersion"], 1);
    }

    #[test]
    fn string_protocol_version_is_rejected() {
        let mut shell = shell();
        let response = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "1" }
            }),
        );
        assert_eq!(response[0]["error"]["code"], -32602);
        assert!(!shell.initialized);
    }

    #[test]
    fn canned_frames_echo_the_prompt_and_ignore_resource_blocks() {
        let mut shell = shell();
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let input = "fixture-echo: line one\nline two \"quoted\" 回声  ";
        let (id, echoed_session, text) = prompt_step(
            &mut shell,
            &session_id,
            json!([
                { "type": "text", "text": input },
                { "type": "resource_link", "uri": "file:///not/opened", "name": "x" },
                { "type": "text", "text": "" }
            ]),
        );
        assert_eq!(id, 3);
        assert_eq!(echoed_session, session_id);
        assert_eq!(text, input);

        let frames = stub_frames(&session_id, &text);
        assert_eq!(frames.len(), 7);
        assert_eq!(frames[0]["params"]["update"]["sessionUpdate"], "plan");
        let entries = frames[0]["params"]["update"]["entries"]
            .as_array()
            .expect("entries");
        assert_eq!(entries[0]["content"], PLAN_RECEIVE);
        assert_eq!(entries[0]["status"], "completed");
        assert_eq!(entries[0]["priority"], "medium");
        assert_eq!(entries[1]["content"], PLAN_STREAM);
        assert_eq!(entries[1]["status"], "in_progress");
        assert_eq!(entries[2]["content"], PLAN_STOP);
        assert_eq!(entries[2]["status"], "pending");

        let chunks: Vec<&str> = frames[1..5]
            .iter()
            .map(|frame| {
                frame["params"]["update"]["content"]["text"]
                    .as_str()
                    .expect("chunk")
            })
            .collect();
        assert_eq!(
            chunks,
            vec![ECHO_LEAD, ECHO_NOTICE, ECHO_SAID, input.trim(),]
        );
        assert_eq!(
            chunks.concat(),
            format!("{ECHO_LEAD}{ECHO_NOTICE}{ECHO_SAID}{}", input.trim())
        );

        let tool = &frames[5]["params"]["update"];
        assert_eq!(tool["sessionUpdate"], "tool_call");
        assert_eq!(tool["toolCallId"], TOOL_CALL_ID);
        assert_eq!(tool["title"], TOOL_TITLE);
        assert_eq!(tool["kind"], "other");
        assert_eq!(tool["status"], "in_progress");
        assert_eq!(tool["rawInput"]["prompt"], input.trim());

        let done = &frames[6]["params"]["update"];
        assert_eq!(done["sessionUpdate"], "tool_call_update");
        assert_eq!(done["toolCallId"], TOOL_CALL_ID);
        assert_eq!(done["status"], "completed");
        assert_eq!(done["content"][0]["type"], "content");
        assert_eq!(done["content"][0]["content"]["text"], TOOL_RESULT);
        assert!(frames.iter().all(|frame| frame.get("id").is_none()));
    }

    #[test]
    fn empty_prompt_and_long_prompt_have_stable_canned_text() {
        assert_eq!(echo_chunks("   \n").last().expect("body"), EMPTY_PROMPT);
        assert_eq!(tool_start("   ")["rawInput"]["prompt"], "");
        let long = "y".repeat(250);
        assert_eq!(echo_chunks(&long).last().expect("body"), &long);
        assert_eq!(
            tool_start(&long)["rawInput"]["prompt"]
                .as_str()
                .unwrap()
                .chars()
                .count(),
            200
        );
    }

    #[test]
    fn unsupported_content_does_not_echo() {
        let mut shell = shell();
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let response = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "image", "data": "aaaa", "mimeType": "image/png" }]
                }
            }),
        );
        assert_eq!(response.len(), 1);
        assert_eq!(response[0]["error"]["code"], -32602);
    }

    #[test]
    fn session_load_is_method_not_found_and_prompt_needs_a_session() {
        let mut shell = shell();
        let early = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "session/prompt",
                "params": { "sessionId": "missing", "prompt": [] }
            }),
        );
        assert_eq!(early[0]["error"]["code"], -32600);

        initialize(&mut shell);
        let missing = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "session/load",
                "params": { "sessionId": "missing", "cwd": "/work" }
            }),
        );
        assert_eq!(missing[0]["error"]["code"], -32601);

        let unknown = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "session/prompt",
                "params": { "sessionId": "missing", "prompt": [] }
            }),
        );
        assert_eq!(unknown[0]["error"]["code"], -32602);
        assert_eq!(unknown[0]["error"]["message"], "unknown session");
    }

    #[test]
    fn unimplemented_session_methods_do_not_create_a_session() {
        let mut shell = shell();
        let early = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/resume",
                "params": { "sessionId": "not-created" }
            }),
        );
        assert_eq!(early[0]["error"]["code"], -32601);
        assert_eq!(early[0]["error"]["message"], "method not found");
        assert!(early[0].get("result").is_none());
        assert!(!shell.initialized);
        assert!(shell.sessions.is_empty());

        initialize(&mut shell);
        for (id, method) in [
            (11, "session/load"),
            (12, "session/resume"),
            (13, "session/fork"),
            (14, "session/set_config_option"),
        ] {
            let response = messages(
                &mut shell,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": method,
                    "params": {
                        "sessionId": "not-created",
                        "cwd": "/work",
                        "mcpServers": []
                    }
                }),
            );
            assert_eq!(response.len(), 1, "{method}: {response:?}");
            assert_eq!(response[0]["id"], json!(id));
            assert!(response[0].get("result").is_none(), "{method}");
            assert_eq!(response[0]["error"]["code"], -32601, "{method}");
            assert_eq!(response[0]["error"]["message"], "method not found");
        }
        assert!(shell.sessions.is_empty());

        let prompt = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "session/prompt",
                "params": {
                    "sessionId": "not-created",
                    "prompt": [{ "type": "text", "text": "no session" }]
                }
            }),
        );
        assert_eq!(prompt[0]["error"]["code"], -32602);
        assert_eq!(prompt[0]["error"]["message"], "unknown session");
    }

    #[test]
    fn cancel_notification_has_no_response_and_keeps_the_session() {
        let mut shell = shell();
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        match step(
            &mut shell,
            &json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            })
            .to_string(),
        ) {
            Step::Cancel {
                messages,
                session_id: cancelled,
            } => {
                assert!(messages.is_empty());
                assert_eq!(cancelled, session_id);
            }
            other => panic!("expected a cancel step: {other:?}"),
        }
        let request = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            }),
        );
        assert_eq!(
            request,
            vec![json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": {}
            })]
        );
        let (_id, _session, text) = prompt_step(
            &mut shell,
            &session_id,
            json!([{ "type": "text", "text": "still here" }]),
        );
        assert_eq!(text, "still here");
    }

    #[test]
    fn blank_lines_are_ignored_and_garbage_is_a_parse_error() {
        let mut shell = shell();
        assert!(matches!(
            step(&mut shell, "   "),
            Step::Messages(messages) if messages.is_empty()
        ));
        match step(&mut shell, "{") {
            Step::Messages(response) => {
                assert_eq!(response[0]["id"], serde_json::Value::Null);
                assert_eq!(response[0]["error"]["code"], -32700);
            }
            other => panic!("expected a parse error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn cancel_between_frames_omits_the_rest_of_the_turn() {
        let gate = CancelGate::new();
        let cancel_after = gate.clone();
        let mut frames = Vec::new();
        let stop = drive_stub_turn("sess", "cancel me", &gate, None, |frame| {
            frames.push(frame);
            if frames.len() == 2 {
                cancel_after.cancel();
            }
            true
        })
        .await;
        assert_eq!(stop, "cancelled");
        assert_eq!(frames, stub_frames("sess", "cancel me")[..2]);
        assert_eq!(frames[1]["params"]["update"]["content"]["text"], ECHO_LEAD);
    }

    #[tokio::test]
    async fn cancelled_before_the_first_frame_emits_nothing() {
        let gate = CancelGate::new();
        gate.cancel();
        let mut frames = Vec::new();
        let stop = drive_stub_turn("sess", "hi", &gate, None, |frame| {
            frames.push(frame);
            true
        })
        .await;
        assert_eq!(stop, "cancelled");
        assert!(frames.is_empty());
    }

    #[tokio::test]
    async fn serve_streams_the_canned_turn_then_ends() {
        let (mut client, server) = with_server().await;
        let session_id = open_session(&mut client).await;
        let text = "fixture-echo: line one\nline two \"quoted\" 回声";
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": text }]
                }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        assert_eq!(updates, stub_frames(&session_id, text));
        assert_eq!(done["result"]["stopReason"], "end_turn");
        assert!(done.get("error").is_none());

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "second" }]
                }
            }),
        )
        .await;
        let (second, done) = read_until_id(&mut client, 4).await;
        assert_eq!(second, stub_frames(&session_id, "second"));
        assert_eq!(done["result"]["stopReason"], "end_turn");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server timed out")
            .expect("server task")
            .expect("serve");
    }

    #[tokio::test]
    async fn serve_cancel_stops_the_turn_before_later_frames() {
        let (mut client, server) = with_server().await;
        let session_id = open_session(&mut client).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "cancel me" }]
                }
            }),
        )
        .await;
        let first = read_json(&mut client.reader).await;
        assert_eq!(first["params"]["update"]["sessionUpdate"], "plan");
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        let mut seen = vec![first];
        seen.extend(updates);
        let expected = stub_frames(&session_id, "cancel me");
        assert!(
            (2..expected.len()).contains(&seen.len()),
            "cancel should omit later frames, saw {} of {}",
            seen.len(),
            expected.len()
        );
        assert_eq!(seen, expected[..seen.len()]);
        assert_eq!(seen[1]["params"]["update"]["content"]["text"], ECHO_LEAD);
        assert_eq!(done["result"]["stopReason"], "cancelled");
        assert!(done.get("error").is_none());

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "after" }]
                }
            }),
        )
        .await;
        let (second, again) = read_until_id(&mut client, 5).await;
        assert_eq!(second, stub_frames(&session_id, "after"));
        assert_eq!(again["result"]["stopReason"], "end_turn");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server timed out")
            .expect("server task")
            .expect("serve");
    }

    #[tokio::test]
    async fn second_prompt_while_a_turn_is_running_is_rejected() {
        let (mut client, server) = with_server().await;
        let session_id = open_session(&mut client).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "first" }]
                }
            }),
        )
        .await;
        let _plan = read_json(&mut client.reader).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "overlap" }]
                }
            }),
        )
        .await;
        let mut saw_error = false;
        let mut saw_end = false;
        for _ in 0..12 {
            let message = read_json(&mut client.reader).await;
            if message["id"] == 9 {
                assert_eq!(message["error"]["code"], -32600);
                assert_eq!(message["error"]["message"], "prompt in progress");
                saw_error = true;
            } else if message["id"] == 3 {
                assert_eq!(message["result"]["stopReason"], "end_turn");
                saw_end = true;
            }
            if saw_error && saw_end {
                break;
            }
        }
        assert!(saw_error, "overlapping prompt was accepted");
        assert!(saw_end, "the first turn did not finish");
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server timed out")
            .expect("server task")
            .expect("serve");
    }

    #[tokio::test]
    async fn serve_writes_one_json_line_and_returns_on_eof() {
        let (mut client, server) = with_server().await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
        )
        .await;
        let response = read_json(&mut client.reader).await;
        assert_eq!(response["result"]["protocolVersion"], 1);
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server timed out")
            .expect("server task")
            .expect("serve");
    }

    #[tokio::test]
    async fn closed_stdin_ends_the_shell() {
        let (agent, client) = tokio::io::duplex(64);
        drop(client);
        let (agent_read, agent_write) = tokio::io::split(agent);
        serve(BufReader::new(agent_read), agent_write)
            .await
            .expect("eof");
    }

    #[tokio::test]
    async fn oversized_message_is_rejected() {
        let (read, write) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            let mut writer = write;
            let payload = vec![b'a'; MAX_MESSAGE_BYTES];
            let _ = writer.write_all(&payload).await;
            let _ = writer.write_all(b"\n").await;
        });
        let error = read_message(&mut BufReader::new(read))
            .await
            .expect_err("oversized");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let _ = writer.await;
    }

    fn manual_shell(now_ms: u64, budget_ms: f64) -> Shell {
        let mut shell = shell();
        shell.warm = super::WarmSlot::Manual(super::WarmSessionManager::new(
            super::WarmIdleBudget::Milliseconds(budget_ms),
            super::ManualClock::new(now_ms),
        ));
        shell
    }

    fn set_manual_clock(shell: &mut Shell, now_ms: u64) {
        match &mut shell.warm {
            super::WarmSlot::Manual(manager) => manager.clock_mut().set(now_ms),
            _ => panic!("expected a manual warm-session clock"),
        }
    }

    fn warm_pid(shell: &Shell, key: &str) -> u32 {
        match &shell.warm {
            super::WarmSlot::Manual(manager) => manager.child_id(key).expect("warm child"),
            _ => panic!("expected a manual warm-session clock"),
        }
    }

    fn process_running(pid: u32) -> bool {
        #[cfg(unix)]
        {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("kill -0")
                .success()
        }
        #[cfg(windows)]
        {
            let root = std::env::var("SystemRoot").expect("SystemRoot");
            let tasklist = std::path::PathBuf::from(root)
                .join("System32")
                .join("tasklist.exe");
            let output = std::process::Command::new(tasklist)
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .expect("tasklist");
            assert!(output.status.success(), "tasklist {}", output.status);
            let text = String::from_utf8_lossy(&output.stdout);
            let needle = format!("\"{pid}\"");
            text.lines().any(|line| {
                line.split(',')
                    .nth(1)
                    .is_some_and(|field| field.trim() == needle)
            })
        }
    }

    fn bearer_header(token: &str) -> serde_json::Value {
        json!({ "name": "Authorization", "value": format!("Bearer {token}") })
    }

    #[test]
    fn mcp_http_bit_matches_the_gate_in_both_directions() {
        let samples = [
            (None, false),
            (Some(""), false),
            (Some("0"), false),
            (Some("false"), false),
            (Some("no"), false),
            (Some("1"), true),
            (Some("true"), true),
            (Some("YES"), true),
            (Some(" yes "), true),
        ];
        for (raw, enabled) in samples {
            let gate = super::mcp_http_enabled_from_env_value(raw);
            assert_eq!(gate, enabled, "{raw:?}");
            let caps = super::AcpMcpCapabilities::with_http(gate);
            assert_eq!(caps.http, enabled, "{raw:?}");
            assert!(!caps.sse, "{raw:?}");
            let mut shell = shell();
            shell.mcp_http = gate;
            let response = initialize(&mut shell);
            assert_eq!(
                response[0]["result"]["agentCapabilities"]["mcpCapabilities"],
                json!({ "http": enabled, "sse": false }),
                "{raw:?}"
            );
            assert_eq!(
                response[0]["result"]["agentCapabilities"]["sessionCapabilities"],
                json!({})
            );
        }
    }

    #[test]
    fn http_gate_off_still_accepts_legacy_mcp_servers() {
        let mut shell = shell();
        initialize(&mut shell);
        let response = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": {
                    "cwd": "/work",
                    "mcpServers": [{ "name": "unused", "command": "do-not-spawn" }]
                }
            }),
        );
        assert!(response[0].get("error").is_none(), "{response:?}");
        assert!(
            !response[0]["result"]["sessionId"]
                .as_str()
                .expect("session id")
                .is_empty()
        );
    }

    #[test]
    fn http_gate_rejects_non_loopback_https_empty_bearer_and_over_limit() {
        let mut shell = shell();
        shell.mcp_http = true;
        initialize(&mut shell);
        let token = "canary-bearer-token-9f3a";
        let header = bearer_header(token);
        let mut too_many = Vec::new();
        for _ in 0..65 {
            too_many.push(json!({}));
        }
        let rejected = [
            json!([{
                "type": "http",
                "name": "local",
                "url": "https://127.0.0.1/mcp",
                "headers": [header.clone()]
            }]),
            json!([{
                "type": "http",
                "name": "local",
                "url": "http://example.com/mcp",
                "headers": [header.clone()]
            }]),
            json!([{
                "type": "http",
                "name": "local",
                "url": "http://127.0.0.1:9/mcp",
                "headers": [{ "name": "Authorization", "value": "Bearer " }]
            }]),
            json!(too_many),
        ];
        for servers in rejected {
            let response = messages(
                &mut shell,
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": { "cwd": "/work", "mcpServers": servers }
                }),
            );
            assert_eq!(response[0]["error"]["code"], -32602, "{response:?}");
            let rendered = response[0].to_string();
            assert!(!rendered.contains(token), "{rendered}");
            assert!(!rendered.contains("example.com"), "{rendered}");
            assert!(response[0].pointer("/result/sessionId").is_none());
            assert!(shell.sessions.is_empty(), "{response:?}");
        }
    }

    #[test]
    fn warm_idle_keeps_holds_and_recycles_on_a_fake_clock() {
        let mut shell = manual_shell(1_000, 1_000.0);
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let pid = warm_pid(&shell, &session_id);
        super::warm_begin_prompt(&mut shell, &session_id, "draft");

        set_manual_clock(&mut shell, 1_999);
        let kept = super::poll_warm(&mut shell.warm, &session_id).expect("poll");
        assert_eq!(
            kept.action,
            vyane_kernel::warm_session::SessionIdleAction::Keep
        );
        assert!(process_running(pid), "child died inside the budget");

        super::set_warm_tool(&mut shell.warm, &session_id, true).expect("tool");
        set_manual_clock(&mut shell, 2_999);
        let held = super::poll_warm(&mut shell.warm, &session_id).expect("poll");
        assert_eq!(
            held.action,
            vyane_kernel::warm_session::SessionIdleAction::HoldForTool
        );
        assert!(
            process_running(pid),
            "child died while a tool was in flight"
        );

        super::set_warm_tool(&mut shell.warm, &session_id, false).expect("tool");
        set_manual_clock(&mut shell, 3_999);
        let recycled = super::poll_warm(&mut shell.warm, &session_id).expect("poll");
        assert_eq!(
            recycled.action,
            vyane_kernel::warm_session::SessionIdleAction::Recycle
        );
        assert!(!process_running(pid), "recycled child is still running");
    }

    #[tokio::test]
    async fn start_turn_submits_the_prompt_to_the_warm_manager() {
        let mut shell = manual_shell(0, 60_000.0);
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut turn = None;
        super::start_turn(
            &mut shell,
            &tx,
            &mut turn,
            json!(3),
            session_id.clone(),
            "hello".to_string(),
        );
        match &shell.warm {
            super::WarmSlot::Manual(manager) => {
                assert_eq!(
                    manager.active_prompt(&session_id).expect("session"),
                    Some("hello")
                );
            }
            _ => panic!("expected a manual warm session"),
        }
        drop(turn);
    }

    #[tokio::test]
    async fn cancel_reaps_orphans_according_to_the_job_switch() {
        let cases = [
            (vyane_core::proc::OrphanReapPolicy::job_tree(), true),
            (vyane_core::proc::OrphanReapPolicy::direct_only(), false),
        ];
        for (policy, closes) in cases {
            let mut shell = manual_shell(0, 60_000.0);
            shell.job_policy = policy;
            initialize(&mut shell);
            let session_id = new_session(&mut shell);
            let pid = warm_pid(&shell, &session_id);
            shell
                .sessions
                .get_mut(&session_id)
                .expect("session")
                .force_active = Some(2);
            let line = json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            })
            .to_string();
            let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
            let mut turn = None;
            let mut writer = tokio::io::sink();
            let (dial_tx, _dial_rx) = tokio::sync::mpsc::unbounded_channel();
            let mut dials = super::DialPump {
                tx: dial_tx,
                tasks: Vec::new(),
            };
            super::handle_line(&mut shell, &line, &tx, &mut turn, &mut dials, &mut writer)
                .await
                .expect("cancel");
            let session = shell.sessions.get(&session_id).expect("session");
            assert_eq!(session.cancels, 1, "{policy:?}");
            assert!(session.direct_exited, "{policy:?}");
            assert_eq!(session.job_closed, closes, "{policy:?}");
            assert!(
                !process_running(pid),
                "{policy:?} left the direct child running"
            );
        }
    }

    #[test]
    fn config_options_round_trip_and_bad_values_are_not_echoed() {
        let mut shell = shell();
        shell.config_enabled = true;
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        for (config_id, value) in [
            ("model", "demo-model"),
            ("thought_level", "high"),
            ("mode", "plan"),
        ] {
            let response = messages(
                &mut shell,
                json!({
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "session/set_config_option",
                    "params": {
                        "sessionId": session_id,
                        "configId": config_id,
                        "value": value
                    }
                }),
            );
            assert!(response[0].get("error").is_none(), "{response:?}");
        }
        assert_eq!(
            shell.sessions[&session_id]
                .config
                .get("model")
                .map(String::as_str),
            Some("demo-model")
        );
        assert_eq!(
            shell.sessions[&session_id]
                .config
                .get("thought_level")
                .map(String::as_str),
            Some("high")
        );
        assert_eq!(
            shell.sessions[&session_id]
                .config
                .get("mode")
                .map(String::as_str),
            Some("plan")
        );

        let secret = "sk-live-canary-token-value";
        let rejected = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "session/set_config_option",
                "params": {
                    "sessionId": session_id,
                    "configId": "thought_level",
                    "value": secret
                }
            }),
        );
        assert_eq!(rejected[0]["error"]["code"], -32602);
        assert_eq!(rejected[0]["error"]["message"], "invalid config value");
        assert!(!rejected[0].to_string().contains(secret));
        assert_eq!(
            shell.sessions[&session_id]
                .config
                .get("thought_level")
                .map(String::as_str),
            Some("high")
        );

        let unknown = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "session/set_config_option",
                "params": {
                    "sessionId": session_id,
                    "configId": "api_token",
                    "value": secret
                }
            }),
        );
        assert_eq!(unknown[0]["error"]["message"], "unknown config option");
        assert!(!unknown[0].to_string().contains(secret));
        assert!(!shell.sessions[&session_id].config.contains_key("api_token"));
    }

    #[test]
    fn real_mode_flag_parsing_rejects_typos_and_keeps_the_default_off() {
        assert!(!super::parse_real_flag(None).expect("unset"));
        assert!(!super::parse_real_flag(Some("")).expect("blank"));
        assert!(!super::parse_real_flag(Some("0")).expect("zero"));
        assert!(!super::parse_real_flag(Some("false")).expect("false"));
        assert!(super::parse_real_flag(Some(" yes ")).expect("yes"));
        assert!(super::parse_real_flag(Some("maybe")).is_err());
        assert!(!super::parse_backend(None).expect("unset"));
        assert!(!super::parse_backend(Some("echo")).expect("echo"));
        assert!(!super::parse_backend(Some("stub")).expect("stub"));
        assert!(super::parse_backend(Some("service")).expect("service"));
        assert!(super::parse_backend(Some("http")).is_err());
        assert_eq!(
            super::parse_warm_max(None).expect("default"),
            super::DEFAULT_WARM_ACTIVE_MAX
        );
        assert_eq!(super::DEFAULT_WARM_ACTIVE_MAX, 32);
        assert_eq!(super::parse_warm_max(Some("2")).expect("two"), 2);
        assert!(super::parse_warm_max(Some("0")).is_err());
        assert!(super::parse_warm_max(Some("4097")).is_err());
        assert!(super::parse_warm_max(Some("nope")).is_err());
    }

    #[test]
    fn real_initialize_flips_only_the_load_session_bit() {
        let mut closed = shell();
        let closed_init = initialize(&mut closed);
        assert_eq!(
            closed_init[0]["result"]["agentCapabilities"]["loadSession"],
            false
        );
        let runner: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(Vec::new()));
        let mut real = super::Shell::from_gates(super::Gates::real(runner, None));
        let real_init = initialize(&mut real);
        assert_eq!(
            real_init[0]["result"]["agentCapabilities"]["loadSession"],
            true
        );
        assert_eq!(
            real_init[0]["result"]["agentCapabilities"]["sessionCapabilities"],
            json!({})
        );
        let mut flipped = real_init[0]["result"].clone();
        flipped["agentCapabilities"]["loadSession"] = json!(false);
        assert_eq!(flipped, closed_init[0]["result"]);
    }

    #[test]
    fn real_mode_loads_a_known_session_and_rejects_an_unknown_one() {
        let runner: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(Vec::new()));
        let mut shell = super::Shell::from_gates(super::Gates::real(runner, None));
        let early = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/load",
                "params": { "sessionId": "missing", "cwd": "/work", "mcpServers": [] }
            }),
        );
        assert_eq!(early[0]["error"]["code"], -32600);
        assert!(shell.sessions.is_empty());

        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let loaded = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "session/load",
                "params": { "sessionId": session_id, "cwd": "/work", "mcpServers": [] }
            }),
        );
        assert_eq!(loaded[0]["result"]["sessionId"], session_id);
        assert_eq!(shell.sessions.len(), 1);

        let moved = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "session/load",
                "params": { "sessionId": session_id, "cwd": "/elsewhere", "mcpServers": [] }
            }),
        );
        assert_eq!(moved[0]["error"]["code"], -32602);
        assert!(!moved[0].to_string().contains("/elsewhere"));

        let unknown = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "session/load",
                "params": { "sessionId": "missing", "cwd": "/work", "mcpServers": [] }
            }),
        );
        assert_eq!(unknown[0]["error"]["code"], -32602);
        assert_eq!(unknown[0]["error"]["message"], "unknown session");
        assert_eq!(shell.sessions.len(), 1);

        let resume = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "session/resume",
                "params": { "sessionId": session_id }
            }),
        );
        assert_eq!(resume[0]["error"]["code"], -32601);
    }

    #[test]
    fn service_events_project_without_opening_a_socket() {
        let mut tools = super::ToolCalls::default();
        let empty =
            super::harness_from_stream(vyane_kernel::StreamDispatchEvent::Delta(String::new()));
        assert!(super::project_event("s", &empty, &mut tools).is_none());
        let thought = super::harness_from_stream(
            vyane_kernel::StreamDispatchEvent::ReasoningDelta("think".into()),
        );
        let frame = super::project_event("s", &thought, &mut tools).expect("thought");
        assert_eq!(
            frame["params"]["update"]["sessionUpdate"],
            "agent_thought_chunk"
        );
        let call = super::harness_from_stream(vyane_kernel::StreamDispatchEvent::ToolUse {
            name: "read".into(),
            summary: "a.rs".into(),
        });
        let started = super::project_event("s", &call, &mut tools).expect("call");
        assert_eq!(started["params"]["update"]["toolCallId"], "tc-1");
        let done = super::harness_from_stream(vyane_kernel::StreamDispatchEvent::ToolResult {
            name: "read".into(),
            summary: "ok".into(),
            is_error: true,
        });
        let finished = super::project_event("s", &done, &mut tools).expect("result");
        assert_eq!(finished["params"]["update"]["toolCallId"], "tc-1");
        assert_eq!(finished["params"]["update"]["status"], "failed");
    }

    #[test]
    fn warm_cap_is_off_with_the_canned_shell_and_limits_live_children() {
        let mut shell = shell();
        shell.warm_max = 1;
        initialize(&mut shell);
        let first = new_session(&mut shell);
        let second = new_session(&mut shell);
        assert_ne!(first, second);
        assert_eq!(shell.warm_active, 0);
        assert_eq!(shell.sessions.len(), 2);
    }

    #[tokio::test]
    async fn warm_cap_rejects_another_child_until_cancel_releases_the_slot() {
        let mut shell = manual_shell(0, 60_000.0);
        shell.warm_max = 1;
        initialize(&mut shell);
        let session_id = new_session(&mut shell);
        let pid = warm_pid(&shell, &session_id);
        assert_eq!(shell.warm_active, 1);
        let rejected = messages(
            &mut shell,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        assert_eq!(rejected[0]["error"]["code"], -32600);
        assert_eq!(
            rejected[0]["error"]["message"],
            "warm session limit reached"
        );
        assert_eq!(shell.sessions.len(), 1);
        assert!(process_running(pid));

        let line = json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": { "sessionId": session_id }
        })
        .to_string();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let mut turn = None;
        let mut writer = tokio::io::sink();
        let (dial_tx, _dial_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut dials = super::DialPump {
            tx: dial_tx,
            tasks: Vec::new(),
        };
        super::handle_line(&mut shell, &line, &tx, &mut turn, &mut dials, &mut writer)
            .await
            .expect("cancel");
        assert_eq!(shell.warm_active, 0);
        assert!(!process_running(pid));
        let reopened = new_session(&mut shell);
        assert_ne!(reopened, session_id);
        assert_eq!(shell.warm_active, 1);
        assert_eq!(shell.sessions.len(), 2);
    }

    #[tokio::test]
    async fn real_prompt_projects_every_harness_event_and_cancel_stops_the_rest() {
        let runner: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(sample_events()));
        let (mut client, server) = with_real(runner, None).await;
        let session_id = open_session(&mut client).await;
        // initialize was consumed by open_session; loadSession was true.
        assert!(!session_id.is_empty());
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "ignored by the fake runner" }]
                }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        let kinds: Vec<&str> = updates
            .iter()
            .map(|frame| {
                frame["params"]["update"]["sessionUpdate"]
                    .as_str()
                    .expect("kind")
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "plan",
                "agent_thought_chunk",
                "agent_message_chunk",
                "tool_call",
                "tool_call_update"
            ]
        );
        assert_eq!(
            updates[0]["params"]["update"]["entries"][0]["content"],
            "Look around"
        );
        assert_eq!(
            updates[0]["params"]["update"]["entries"][0]["priority"],
            "high"
        );
        assert_eq!(
            updates[0]["params"]["update"]["entries"][0]["status"],
            "pending"
        );
        assert_eq!(
            updates[1]["params"]["update"]["content"]["text"],
            "thinking"
        );
        assert_eq!(updates[2]["params"]["update"]["content"]["text"], "hello");
        assert_eq!(updates[3]["params"]["update"]["toolCallId"], "tc-1");
        assert_eq!(updates[3]["params"]["update"]["status"], "in_progress");
        assert_eq!(updates[4]["params"]["update"]["toolCallId"], "tc-1");
        assert_eq!(updates[4]["params"]["update"]["status"], "completed");
        assert!(
            updates
                .iter()
                .all(|frame| !frame.to_string().contains("Vyane ACP M1 stub"))
        );
        assert_eq!(done["result"]["stopReason"], "end_turn");
        drop(client);
        server.await.expect("server").expect("serve");

        let cancel_runner: std::sync::Arc<dyn super::PromptRunner> = std::sync::Arc::new(
            ScriptedRunner::new(vec![
                vyane_core::HarnessStreamEvent::Delta("partial".into()),
                vyane_core::HarnessStreamEvent::Delta("late".into()),
            ])
            .pause_after(1),
        );
        let (mut client, server) = with_real(cancel_runner, None).await;
        let session_id = open_session(&mut client).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "stop" }]
                }
            }),
        )
        .await;
        let first = read_json(&mut client.reader).await;
        assert_eq!(first["params"]["update"]["content"]["text"], "partial");
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": { "sessionId": session_id }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        assert!(
            updates
                .iter()
                .all(|frame| frame["params"]["update"]["content"]["text"] != "late"),
            "{updates:?}"
        );
        assert_eq!(done["result"]["stopReason"], "cancelled");
        drop(client);
        server.await.expect("server").expect("serve");
    }

    #[tokio::test]
    async fn real_prompt_failure_is_an_internal_error_without_backend_text() {
        let runner: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(Vec::new()).fail());
        let (mut client, server) = with_real(runner, None).await;
        let session_id = open_session(&mut client).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "nope" }]
                }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        assert!(updates.is_empty(), "{updates:?}");
        assert_eq!(done["error"]["code"], -32603);
        assert_eq!(done["error"]["message"], "prompt failed");
        drop(client);
        server.await.expect("server").expect("serve");
    }

    #[tokio::test]
    async fn persisted_catalog_loads_a_known_id_and_rejects_an_unknown_one() {
        let runner: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(sample_events()));
        let catalog: std::sync::Arc<dyn super::SessionCatalog> =
            std::sync::Arc::new(SavedSessions::new(["persisted-1"]));
        let (mut client, server) = with_real(runner, Some(catalog)).await;
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
        )
        .await;
        let init = read_json(&mut client.reader).await;
        assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "session/load",
                "params": {
                    "sessionId": "persisted-1",
                    "cwd": "/work",
                    "mcpServers": []
                }
            }),
        )
        .await;
        let loaded = read_json(&mut client.reader).await;
        assert_eq!(loaded["result"]["sessionId"], "persisted-1");

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "session/load",
                "params": {
                    "sessionId": "missing-session",
                    "cwd": "/work",
                    "mcpServers": []
                }
            }),
        )
        .await;
        let missing = read_json(&mut client.reader).await;
        assert_eq!(missing["error"]["code"], -32602);
        assert_eq!(missing["error"]["message"], "unknown session");
        assert!(!missing.to_string().contains("missing-session"));

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": "persisted-1",
                    "prompt": [{ "type": "text", "text": "go" }]
                }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        assert_eq!(updates.len(), 5, "{updates:?}");
        assert_eq!(done["result"]["stopReason"], "end_turn");
        drop(client);
        server.await.expect("server").expect("serve");
    }

    fn sample_events() -> Vec<vyane_core::HarnessStreamEvent> {
        vec![
            vyane_core::HarnessStreamEvent::Plan {
                entries: vec![vyane_core::PlanEntry {
                    content: "Look around".into(),
                    priority: vyane_core::PlanEntryPriority::High,
                    status: vyane_core::PlanEntryStatus::Pending,
                }],
            },
            vyane_core::HarnessStreamEvent::ReasoningDelta(String::new()),
            vyane_core::HarnessStreamEvent::ReasoningDelta("thinking".into()),
            vyane_core::HarnessStreamEvent::Delta(String::new()),
            vyane_core::HarnessStreamEvent::Delta("hello".into()),
            vyane_core::HarnessStreamEvent::ToolUse {
                name: "read".into(),
                summary: "src/lib.rs".into(),
            },
            vyane_core::HarnessStreamEvent::ToolResult {
                name: "read".into(),
                summary: "file ok".into(),
                is_error: false,
            },
        ]
    }

    async fn with_real(
        runner: std::sync::Arc<dyn super::PromptRunner>,
        catalog: Option<std::sync::Arc<dyn super::SessionCatalog>>,
    ) -> (Client, tokio::task::JoinHandle<std::io::Result<()>>) {
        let (agent, client) = tokio::io::duplex(64 * 1024);
        let (agent_read, agent_write) = tokio::io::split(agent);
        let gates = super::Gates::real(runner, catalog);
        let server = tokio::spawn(async move {
            super::serve_with(BufReader::new(agent_read), agent_write, gates).await
        });
        let (client_read, client_write) = tokio::io::split(client);
        (
            Client {
                writer: client_write,
                reader: BufReader::new(client_read),
            },
            server,
        )
    }

    struct ScriptedRunner {
        events: std::sync::Mutex<Vec<vyane_core::HarnessStreamEvent>>,
        pause_after: usize,
        fail: bool,
    }

    impl ScriptedRunner {
        fn new(events: Vec<vyane_core::HarnessStreamEvent>) -> Self {
            Self {
                events: std::sync::Mutex::new(events),
                pause_after: usize::MAX,
                fail: false,
            }
        }

        fn pause_after(mut self, count: usize) -> Self {
            self.pause_after = count;
            self
        }

        fn fail(mut self) -> Self {
            self.fail = true;
            self
        }
    }

    #[async_trait::async_trait]
    impl super::PromptRunner for ScriptedRunner {
        async fn execute(&self, job: super::PromptJob, sink: super::EventSink) -> super::PromptEnd {
            let events = self
                .events
                .lock()
                .map(|mut guard| std::mem::take(&mut *guard))
                .unwrap_or_default();
            for (index, event) in events.into_iter().enumerate() {
                if job.cancel.is_cancelled() {
                    return super::PromptEnd::Cancelled;
                }
                if index == self.pause_after && job.cancel.pause(Duration::from_secs(5)).await {
                    return super::PromptEnd::Cancelled;
                }
                if !sink.emit(event) {
                    return super::PromptEnd::Cancelled;
                }
            }
            if job.cancel.is_cancelled() {
                return super::PromptEnd::Cancelled;
            }
            if self.fail {
                super::PromptEnd::Failed
            } else {
                super::PromptEnd::Completed {
                    native_session_id: None,
                }
            }
        }
    }

    struct SavedSessions {
        ids: std::sync::Mutex<std::collections::BTreeSet<String>>,
    }

    impl SavedSessions {
        fn new(ids: impl IntoIterator<Item = &'static str>) -> Self {
            Self {
                ids: std::sync::Mutex::new(ids.into_iter().map(str::to_string).collect()),
            }
        }
    }

    #[async_trait::async_trait]
    impl super::SessionCatalog for SavedSessions {
        async fn find(&self, session_id: String) -> Option<String> {
            let ids = self.ids.lock().ok()?;
            ids.get(&session_id).cloned()
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedPrompt {
        cwd: String,
        prompt: String,
        harness: Option<vyane_core::HarnessKind>,
        model: Option<String>,
        sandbox: vyane_core::Sandbox,
        effort: Option<vyane_core::Effort>,
        resume: Option<String>,
    }

    struct RecordingRunner {
        seen: std::sync::Arc<std::sync::Mutex<Vec<RecordedPrompt>>>,
        native_ids: std::sync::Mutex<std::collections::VecDeque<Option<String>>>,
        events: Vec<vyane_core::HarnessStreamEvent>,
    }

    impl RecordingRunner {
        fn new(
            native_ids: impl IntoIterator<Item = Option<&'static str>>,
            events: Vec<vyane_core::HarnessStreamEvent>,
        ) -> (Self, std::sync::Arc<std::sync::Mutex<Vec<RecordedPrompt>>>) {
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let runner = Self {
                seen: std::sync::Arc::clone(&seen),
                native_ids: std::sync::Mutex::new(
                    native_ids
                        .into_iter()
                        .map(|id| id.map(str::to_string))
                        .collect(),
                ),
                events,
            };
            (runner, seen)
        }
    }

    #[async_trait::async_trait]
    impl super::PromptRunner for RecordingRunner {
        async fn execute(&self, job: super::PromptJob, sink: super::EventSink) -> super::PromptEnd {
            self.seen.lock().unwrap().push(RecordedPrompt {
                cwd: job.cwd,
                prompt: job.prompt,
                harness: job.harness,
                model: job.model,
                sandbox: job.sandbox,
                effort: job.effort,
                resume: job.resume,
            });
            for event in &self.events {
                if !sink.emit(event.clone()) {
                    return super::PromptEnd::Cancelled;
                }
            }
            let native_session_id = self.native_ids.lock().unwrap().pop_front().flatten();
            super::PromptEnd::Completed { native_session_id }
        }
    }

    async fn with_gates(
        gates: super::Gates,
    ) -> (Client, tokio::task::JoinHandle<std::io::Result<()>>) {
        let (agent, client) = tokio::io::duplex(64 * 1024);
        let (agent_read, agent_write) = tokio::io::split(agent);
        let server = tokio::spawn(async move {
            super::serve_with(BufReader::new(agent_read), agent_write, gates).await
        });
        let (client_read, client_write) = tokio::io::split(client);
        (
            Client {
                writer: client_write,
                reader: BufReader::new(client_read),
            },
            server,
        )
    }

    #[tokio::test]
    async fn multi_turn_native_session_id_propagates_and_respects_sandbox_and_config() {
        let (runner, seen) = RecordingRunner::new(
            [Some("native-turn-1"), Some("native-turn-2"), None],
            vec![
                vyane_core::HarnessStreamEvent::ToolUse {
                    name: "Read".into(),
                    summary: r#"{"file_path":"src/lib.rs","line":12}"#.into(),
                },
                vyane_core::HarnessStreamEvent::ToolResult {
                    name: "Read".into(),
                    summary: "ok".into(),
                    is_error: false,
                },
                vyane_core::HarnessStreamEvent::Delta("answer".into()),
            ],
        );
        let gates = super::Gates::real_harness(
            vyane_core::HarnessKind::ClaudeCode,
            Some("default-m".into()),
            vyane_core::Sandbox::Write,
            std::sync::Arc::new(runner),
        );
        let (mut client, server) = with_gates(gates).await;

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
        )
        .await;
        let init = read_json(&mut client.reader).await;
        assert_eq!(init["result"]["agentCapabilities"]["loadSession"], true);
        assert_eq!(
            init["result"]["agentCapabilities"]["promptCapabilities"]["image"],
            false
        );
        assert_eq!(
            init["result"]["agentCapabilities"]["mcpCapabilities"],
            json!({ "http": false, "sse": false })
        );
        assert_eq!(init["result"]["_meta"]["vyane"]["harness"], "claude-code");
        assert_eq!(init["result"]["_meta"]["vyane"]["streaming"], true);
        assert_eq!(init["result"]["_meta"]["vyane"]["nativeResume"], true);
        assert_eq!(init["result"]["_meta"]["vyane"]["reasoningEffort"], true);

        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/repo", "mcpServers": [] }
            }),
        )
        .await;
        let created = read_json(&mut client.reader).await;
        let session_id = created["result"]["sessionId"]
            .as_str()
            .expect("sessionId")
            .to_string();
        let config_options = created["result"]["configOptions"]
            .as_array()
            .expect("configOptions");
        let option_ids: Vec<&str> = config_options
            .iter()
            .map(|opt| opt["id"].as_str().unwrap())
            .collect();
        assert_eq!(option_ids, vec!["mode", "model", "thought_level"]);
        assert_eq!(config_options[0]["currentValue"], "code");
        assert_eq!(config_options[1]["currentValue"], "default-m");

        // Turn 1: Write sandbox from CLI default, no prior resume handle.
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "turn 1" }]
                }
            }),
        )
        .await;
        let (updates, done) = read_until_id(&mut client, 3).await;
        assert_eq!(done["result"]["stopReason"], "end_turn");
        let tool_call = &updates[0]["params"]["update"];
        assert_eq!(tool_call["sessionUpdate"], "tool_call");
        assert_eq!(tool_call["kind"], "read");
        assert_eq!(tool_call["rawInput"]["file_path"], "src/lib.rs");
        assert_eq!(
            tool_call["locations"],
            json!([{ "path": "src/lib.rs", "line": 12 }])
        );

        // Switch mode -> plan (read-only), model -> next-m, thought_level -> high.
        for (req_id, cfg_id, val) in [
            (4, "mode", "plan"),
            (5, "model", "next-m"),
            (6, "thought_level", "high"),
        ] {
            send(
                &mut client,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "session/set_config_option",
                    "params": {
                        "sessionId": session_id,
                        "configId": cfg_id,
                        "value": val
                    }
                }),
            )
            .await;
            let resp = read_json(&mut client.reader).await;
            assert!(resp.get("error").is_none(), "{resp}");
        }

        // Turn 2: resumes native-turn-1 with ReadOnly sandbox + updated model/effort.
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "turn 2" }]
                }
            }),
        )
        .await;
        let (_, done) = read_until_id(&mut client, 7).await;
        assert_eq!(done["result"]["stopReason"], "end_turn");

        // Switch back to code mode (Write sandbox).
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "session/set_config_option",
                "params": {
                    "sessionId": session_id,
                    "configId": "mode",
                    "value": "code"
                }
            }),
        )
        .await;
        let mode_resp = read_json(&mut client.reader).await;
        assert!(mode_resp.get("error").is_none(), "{mode_resp}");

        // Turn 3: resumes native-turn-2 with Write sandbox.
        send(
            &mut client,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": "turn 3" }]
                }
            }),
        )
        .await;
        let (_, done) = read_until_id(&mut client, 9).await;
        assert_eq!(done["result"]["stopReason"], "end_turn");

        drop(client);
        server.await.expect("server").expect("serve");

        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        assert_eq!(recorded[0].cwd, "/repo");
        assert_eq!(recorded[0].prompt, "turn 1");
        assert_eq!(
            recorded[0].harness,
            Some(vyane_core::HarnessKind::ClaudeCode)
        );
        assert_eq!(recorded[0].sandbox, vyane_core::Sandbox::Write);
        assert_eq!(recorded[0].model.as_deref(), Some("default-m"));
        assert_eq!(recorded[0].effort, None);
        assert_eq!(recorded[0].resume, None);

        assert_eq!(recorded[1].prompt, "turn 2");
        assert_eq!(recorded[1].sandbox, vyane_core::Sandbox::ReadOnly);
        assert_eq!(recorded[1].model.as_deref(), Some("next-m"));
        assert_eq!(recorded[1].effort, Some(vyane_core::Effort::High));
        assert_eq!(recorded[1].resume.as_deref(), Some("native-turn-1"));

        assert_eq!(recorded[2].prompt, "turn 3");
        assert_eq!(recorded[2].sandbox, vyane_core::Sandbox::Write);
        assert_eq!(recorded[2].resume.as_deref(), Some("native-turn-2"));
    }

    #[test]
    fn harness_capabilities_shape_config_options_and_reject_unsupported_changes() {
        let dummy: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(Vec::new()));

        // Cursor CLI: no reasoning_effort, no Sandbox::Write.
        let mut cursor = Shell::from_gates(super::Gates::real_harness(
            vyane_core::HarnessKind::Other("cursor-cli".into()),
            None,
            vyane_core::Sandbox::ReadOnly,
            std::sync::Arc::clone(&dummy),
        ));
        initialize(&mut cursor);
        let created = messages(
            &mut cursor,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        let sid = created[0]["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        let ids: Vec<&str> = created[0]["result"]["configOptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|opt| opt["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["mode", "model"]);
        // Setting thought_level on cursor-cli is rejected.
        let no_thought = messages(
            &mut cursor,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "thought_level", "value": "high" }
            }),
        );
        assert_eq!(no_thought[0]["error"]["code"], -32602);
        // Switching mode=code when started with ReadOnly must not escalate to Full.
        let no_write = messages(
            &mut cursor,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "mode", "value": "code" }
            }),
        );
        assert_eq!(no_write[0]["error"]["code"], -32602);

        // Grok Build: Write/Full only, has reasoning_effort.
        let mut grok = Shell::from_gates(super::Gates::real_harness(
            vyane_core::HarnessKind::Other("grok-build".into()),
            None,
            vyane_core::Sandbox::Write,
            dummy,
        ));
        initialize(&mut grok);
        let created = messages(
            &mut grok,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        let sid = created[0]["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        let mode_opts: Vec<&str> = created[0]["result"]["configOptions"][0]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|opt| opt["value"].as_str().unwrap())
            .collect();
        assert_eq!(mode_opts, vec!["code"]);
        let no_ask = messages(
            &mut grok,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "mode", "value": "ask" }
            }),
        );
        assert_eq!(no_ask[0]["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn oversized_single_frame_returns_jsonrpc_error_and_keeps_server_alive() {
        let (mut client, server) = with_server().await;

        // Send a single > 1 MiB line, followed immediately by a valid initialize request.
        let mut oversized = vec![b'x'; MAX_MESSAGE_BYTES + 256];
        oversized.push(b'\n');
        client
            .writer
            .write_all(&oversized)
            .await
            .expect("write oversized");
        client.writer.flush().await.expect("flush oversized");

        let error_reply = read_json(&mut client.reader).await;
        assert_eq!(error_reply["id"], serde_json::Value::Null);
        assert_eq!(error_reply["error"]["code"], -32600);
        assert_eq!(
            error_reply["error"]["message"],
            "ACP message exceeds maximum frame size"
        );

        // The stdio server loop is still alive and serves subsequent requests normally.
        let session_id = open_session(&mut client).await;
        assert!(!session_id.is_empty());

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("server timed out")
            .expect("server task")
            .expect("serve exited cleanly");
    }

    #[test]
    fn gates_from_args_validates_harness_sandbox_and_model() {
        let valid_claude = super::AcpArgs {
            harness: Some("claude-code".into()),
            model: Some("demo-model".into()),
            sandbox: Some(crate::cli::SandboxArg::Write),
            permission: Some(crate::cli::AcpPermissionArg::Auto),
            stub: false,
        };
        let gates = super::Gates::from_args_and_env(None, &valid_claude).expect("valid");
        assert!(gates.config);
        assert!(gates.structured_config);
        assert_eq!(gates.default_sandbox, vyane_core::Sandbox::Write);
        assert_eq!(gates.default_model.as_deref(), Some("demo-model"));
        assert!(gates.permission.is_auto());

        let unknown = super::AcpArgs {
            harness: Some("unknown-cli".into()),
            ..Default::default()
        };
        let err = super::Gates::from_args_and_env(None, &unknown)
            .err()
            .expect("unknown harness must fail");
        assert!(err.to_string().contains("unknown --harness"));

        let grok_readonly = super::AcpArgs {
            harness: Some("grok-build".into()),
            ..Default::default()
        };
        let err = super::Gates::from_args_and_env(None, &grok_readonly)
            .err()
            .expect("grok-build rejects read-only");
        assert!(err.to_string().contains("does not support `read-only`"));

        let grok_write = super::AcpArgs {
            harness: Some("grok-build".into()),
            sandbox: Some(crate::cli::SandboxArg::Write),
            ..Default::default()
        };
        assert!(super::Gates::from_args_and_env(None, &grok_write).is_ok());

        let cursor_write = super::AcpArgs {
            harness: Some("cursor-cli".into()),
            sandbox: Some(crate::cli::SandboxArg::Write),
            ..Default::default()
        };
        assert!(super::Gates::from_args_and_env(None, &cursor_write).is_err());

        let agy_write = super::AcpArgs {
            harness: Some("agy".into()),
            sandbox: Some(crate::cli::SandboxArg::Write),
            ..Default::default()
        };
        assert!(super::Gates::from_args_and_env(None, &agy_write).is_err());

        let auto_full = super::AcpArgs {
            harness: Some("auto".into()),
            sandbox: Some(crate::cli::SandboxArg::Full),
            ..Default::default()
        };
        let gates = super::Gates::from_args_and_env(None, &auto_full).expect("auto");
        assert_eq!(gates.default_sandbox, vyane_core::Sandbox::Full);
    }

    #[test]
    fn readonly_sandbox_ceiling_blocks_mode_code_escalation_for_claude_code_and_auto() {
        let dummy: std::sync::Arc<dyn super::PromptRunner> =
            std::sync::Arc::new(ScriptedRunner::new(Vec::new()));

        // 1. Explicit `claude-code` started with ReadOnly ceiling:
        //    `claude-code` supports Write, so only the process ceiling blocks `code`.
        let mut claude = Shell::from_gates(super::Gates::real_harness(
            vyane_core::HarnessKind::ClaudeCode,
            None,
            vyane_core::Sandbox::ReadOnly,
            std::sync::Arc::clone(&dummy),
        ));
        let init = messages(
            &mut claude,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": 1 }
            }),
        );
        // Must not advertise unenforced permission policy in `_meta.vyane`.
        assert!(
            init[0]["result"]["_meta"]["vyane"]
                .get("permission")
                .is_none()
        );

        let created = messages(
            &mut claude,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        let sid = created[0]["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        let claude_modes: Vec<&str> = created[0]["result"]["configOptions"][0]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|opt| opt["value"].as_str().unwrap())
            .collect();
        assert_eq!(claude_modes, vec!["ask", "plan", "architect"]);
        let escalate = messages(
            &mut claude,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "mode", "value": "code" }
            }),
        );
        assert_eq!(escalate[0]["error"]["code"], -32602);
        assert_eq!(
            super::prompt_sandbox(&claude, &sid),
            vyane_core::Sandbox::ReadOnly
        );

        // 2. `--harness auto` (no fixed HarnessKind) with ReadOnly ceiling:
        let mut auto_gates = super::Gates::real(std::sync::Arc::clone(&dummy), None);
        auto_gates.config = true;
        auto_gates.structured_config = true;
        let mut auto_shell = Shell::from_gates(auto_gates);
        initialize(&mut auto_shell);
        let created = messages(
            &mut auto_shell,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "session/new",
                "params": { "cwd": "/work", "mcpServers": [] }
            }),
        );
        let sid = created[0]["result"]["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        let auto_modes: Vec<&str> = created[0]["result"]["configOptions"][0]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|opt| opt["value"].as_str().unwrap())
            .collect();
        assert_eq!(auto_modes, vec!["ask", "plan", "architect"]);
        let escalate = messages(
            &mut auto_shell,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "mode", "value": "code" }
            }),
        );
        assert_eq!(escalate[0]["error"]["code"], -32602);
        assert_eq!(
            super::prompt_sandbox(&auto_shell, &sid),
            vyane_core::Sandbox::ReadOnly
        );

        // 3. Legacy `VYANE_ACP_REAL=1 VYANE_ACP_CONFIG=1` (structured_config=false, ReadOnly):
        let mut legacy_gates = super::Gates::real(dummy, None);
        legacy_gates.config = true;
        let mut legacy = Shell::from_gates(legacy_gates);
        initialize(&mut legacy);
        let sid = new_session(&mut legacy);
        let escalate = messages(
            &mut legacy,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "session/set_config_option",
                "params": { "sessionId": sid, "configId": "mode", "value": "code" }
            }),
        );
        assert_eq!(escalate[0]["error"]["code"], -32602);
        assert_eq!(
            super::prompt_sandbox(&legacy, &sid),
            vyane_core::Sandbox::ReadOnly
        );
    }

    #[test]
    fn real_harness_rejects_unenforced_permission_policies() {
        for (harness, sandbox, permission, needle) in [
            (
                "claude-code",
                None,
                crate::cli::AcpPermissionArg::Ask,
                "--permission ask",
            ),
            (
                "claude-code",
                Some(crate::cli::SandboxArg::Write),
                crate::cli::AcpPermissionArg::Ask,
                "--permission ask",
            ),
            (
                "claude-code",
                Some(crate::cli::SandboxArg::Write),
                crate::cli::AcpPermissionArg::Deny,
                "--permission deny",
            ),
            (
                "claude-code",
                Some(crate::cli::SandboxArg::ReadOnly),
                crate::cli::AcpPermissionArg::Deny,
                "--permission deny",
            ),
            (
                "auto",
                None,
                crate::cli::AcpPermissionArg::Ask,
                "--permission ask",
            ),
            (
                "auto",
                Some(crate::cli::SandboxArg::Write),
                crate::cli::AcpPermissionArg::Deny,
                "--permission deny",
            ),
        ] {
            let args = super::AcpArgs {
                harness: Some(harness.into()),
                sandbox,
                permission: Some(permission),
                ..Default::default()
            };
            let err = super::Gates::from_args_and_env(None, &args)
                .err()
                .unwrap_or_else(|| {
                    panic!(
                        "expected failure for harness={harness} sandbox={sandbox:?} permission={permission:?}"
                    )
                });
            assert!(
                err.to_string().contains(needle),
                "unexpected error for harness={harness}: {err}"
            );
        }

        // Stub mode still allows ask and deny explicitly.
        for permission in [
            crate::cli::AcpPermissionArg::Ask,
            crate::cli::AcpPermissionArg::Deny,
            crate::cli::AcpPermissionArg::Auto,
        ] {
            let stub_args = super::AcpArgs {
                stub: true,
                permission: Some(permission),
                ..Default::default()
            };
            assert!(super::Gates::from_args_and_env(None, &stub_args).is_ok());
        }
    }
}
