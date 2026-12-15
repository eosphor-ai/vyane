//! # vyane-mcp
//!
//! An MCP (Model Context Protocol) server that exposes vyane's execution,
//! consensus, history, session, and static diagnostic operations as callable tools.
//!
//! The server is transport-agnostic: it wraps a [`vyane_service::VyaneService`]
//! and registers thirteen base tools (`vyane_dispatch`, `vyane_broadcast`,
//! `vyane_roundtable`, `vyane_decompose`, `vyane_collaborate`, `vyane_history`,
//! `vyane_sessions`, `vyane_session_inspect`, `vyane_route`, `vyane_check`,
//! `vyane_workflow_plan`, `vyane_feedback`, and `vyane_outcomes`). `vyane_roundtable` runs the service
//! roundtable runner over two to eight `id=provider/model` targets. It does not
//! accept a workdir, a host path, or a caller-supplied stance prompt.
//! `vyane_decompose` runs the service decomposition runner over a supplied plan
//! or a planner target. Arguments and a supplied plan are checked before any
//! step runs, `dry_run` returns the layer preview without calling a model, and
//! the result never contains the task or subtask instructions.
//! `vyane_collaborate` runs the service collaboration runner (review,
//! consensus, or debate) over one to sixteen `provider/model` direct targets.
//! Arguments, participant resolution, and the session are checked before any
//! turn runs, `dry_run` returns the preview without calling a model, every turn
//! is read-only, and the result never contains the task or a prompt.
//! `vyane_check` accepts an optional `include_capabilities` flag that appends a path-free runtime
//! capability summary (host sandbox backends, rules-manifest counts and digest,
//! per-profile transport identity) to the static report. An embedding process
//! may inject an authenticated [`WorkflowControl`] port to add workflow
//! submit/status/cancel without giving this crate daemon discovery or
//! credentials. It may also inject a [`TaskControl`] port to add owner-scoped
//! background-task tools (`vyane_task_list`, `vyane_task_status`,
//! `vyane_task_cancel`) without giving this crate task-store access. The
//! `vyane mcp` CLI injects both ports and exposes nineteen tools.
//!
//! `vyane_dispatch` and `vyane_broadcast` accept an optional `effort`
//! (`low`, `medium`, `high`, `xhigh`, `max`) that overrides the profile
//! default. A single named CLI-harness target that cannot map the level is
//! refused with `invalid_argument` before anything runs; `auto` routes,
//! failover chains and broadcast targets apply the level per leg under the
//! kernel's effort admission.
//!
//! ## Tool result contract
//!
//! Every tool returns a successful MCP result (`is_error = None/false`) even when
//! the underlying vyane operation failed. Failures are carried in a bounded,
//! structured JSON envelope — `{ "status": "error", "error": { "code",
//! "message" } }` — rather than exposing an `anyhow` chain, provider response,
//! local path, or secret through the MCP boundary. The public error-code set is
//! deliberately closed. Generic successful payloads are capped at 1 MiB;
//! diagnostics use a smaller dedicated budget. If an execution completed but
//! its detailed result is too large, the tool returns a bounded
//! `operation_status=completed` receipt with the run id(s), never a generic
//! limit error that could invite a duplicate retry.
//!
//! Arguments are strict as well: unknown object fields are rejected during
//! deserialization, while semantic errors such as an unsupported sandbox or an
//! out-of-range history limit become the same successful MCP result containing
//! an `invalid_argument` envelope. Validation happens before the service is
//! called.

mod capabilities;
pub mod http_server;
mod task_control;

pub use capabilities::RUNTIME_CAPABILITIES_SCOPE;
pub use task_control::{
    DEFAULT_TASK_LIST_LIMIT, MAX_TASK_LIST_LIMIT, TaskCancelView, TaskControl, TaskControlError,
    TaskControlFuture, TaskListPage, TaskView,
};

pub use http_server::{
    DEFAULT_IO_TIMEOUT, DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MCP_HTTP_PATH, McpHttpServer,
    McpHttpServerConfig, McpHttpServerError, is_allowed_origin, is_loopback_bind_addr, run_http,
    run_http_with_workflow_control,
};

use std::{borrow::Cow, collections::BTreeMap, future::Future, pin::Pin, str::FromStr, sync::Arc};

use anyhow::Result;
use rmcp::{
    ErrorData as McpError, ServiceExt,
    handler::server::router::tool::ToolRouter,
    model::{
        CallToolResult, ContentBlock as Content, Implementation, JsonObject, ProtocolVersion,
        ServerCapabilities, ServerInfo,
    },
    tool, tool_handler, tool_router,
    transport::stdio,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use vyane_core::{Effort, ErrorKind, RunStatus, Target, VyaneError};
use vyane_kernel::{
    COLLABORATION_MAX_PARTICIPANTS_CAP, CollaborationError, CollaborationLimits,
    CollaborationPattern, CollaborationSession, CollaborationStatus,
    DEFAULT_COLLABORATION_MAX_ROUNDS, RoundOutcome,
};
use vyane_router::{DecompositionLimits, DecompositionPlan, Subtask};
use vyane_service::{
    BroadcastParams, CollaborationRequest, CollaborationResult, CollaborationRunError,
    CollaborationRunner, DEFAULT_DECOMPOSE_CONCURRENCY, DEFAULT_OUTCOME_GROUP_BY,
    DIAGNOSTIC_MAX_OUTPUT_BYTES, DecomposeError, DecomposePlanSource, DecomposeReport,
    DecomposeRequest, DecomposeRequestError, DecomposeRunner, DecomposeStatus, DecomposeStepFault,
    DecomposeTarget, DiagnosticError, DiagnosticErrorKind, DispatchParams, HistoryFilter,
    MAX_COLLABORATION_TASK_BYTES, MAX_DECOMPOSE_CONCURRENCY, MAX_DECOMPOSE_TASK_BYTES,
    MAX_ROUNDTABLE_TOPIC_BYTES, MAX_SERVICE_ROUNDTABLE_PARTICIPANTS, MAX_SERVICE_ROUNDTABLE_ROUNDS,
    ParticipantStatus, RoundTranscript, RoundtableConsensusState, RoundtableError,
    RoundtableOutcome, RoundtableParticipant, RoundtableRequest, RoundtableRequestError,
    RoundtableRunError, RoundtableRunner, RoutePreviewParams, RunView,
    ServiceCollaborationExecutor, ServiceDecomposeExecutor, ServiceRoundtableExecutor, SessionView,
    SubtaskOutcome, SubtaskStatus, UnsupportedRequestEffort, VyaneService, parse_outcome_group_by,
};
use vyane_workflow::{
    WORKFLOW_PLAN_MAX_PROMPT_BYTES, WORKFLOW_PLAN_MAX_ROUTE_VALUES, WORKFLOW_PLAN_MAX_SYSTEM_BYTES,
    WORKFLOW_PLAN_MAX_TARGET_BYTES, WORKFLOW_PLAN_MAX_WORKDIR_BYTES, WORKFLOW_SOURCE_MAX_ENTRIES,
    WORKFLOW_SOURCE_MAX_PATH_BYTES, WORKFLOW_SOURCE_MAX_PROMPT_BYTES,
    WORKFLOW_SOURCE_MAX_TOML_BYTES, WORKFLOW_SOURCE_MAX_TOTAL_BYTES, WorkflowRunId,
    WorkflowSourceBundle, WorkflowSourceEntry,
};

const BASE_SERVER_INSTRUCTIONS: &str = "Vyane multi-model dispatch server. \
    Use vyane_dispatch to run a task against a configured target (profile name, provider/model, or auto), \
    vyane_broadcast to fan one task out to several targets concurrently, \
    vyane_roundtable to collect bounded stances from two to eight id=provider/model targets and return a consensus verdict without the topic,     vyane_decompose to run a supplied or planner-produced plan in dependency layers (dry_run=true validates a plan and previews its layers without calling a model; the task and subtask instructions are never returned), \
    vyane_collaborate to run a bounded review, consensus, or debate across one to sixteen provider/model direct targets read-only (dry_run=true validates and previews without calling a model; the task and prompts are never returned), \
    vyane_history to query the run ledger, vyane_sessions to list saved sessions, \
    vyane_session_inspect to inspect one saved session without transcript or native binding details, \
    vyane_route to preview deterministic routing, and vyane_check for a static-only redacted config check (include_capabilities=true adds path-free sandbox, rules-manifest, and transport capability summaries). \
    Use vyane_feedback to rate one of your runs from 1 to 5 and vyane_outcomes for grouped success, failover, cost and rating statistics; ratings never change routing. \
    Use vyane_workflow_plan to compile caller-supplied workflow sources without execution; its payload includes the supplied prompts, system text, and workdirs. \
    A result with operation_status=completed is final even when detail_omitted=true; use its run receipt and never retry it as an execution failure.";

const WORKFLOW_SERVER_INSTRUCTIONS: &str = "Vyane multi-model dispatch and durable workflow server. \
    The execution, history, session, route, check, feedback, outcomes, roundtable, decompose, and collaborate tools retain their base contracts. \
    Use vyane_workflow_plan for static compilation without execution; it returns supplied prompts, system text, and workdirs. \
    Use vyane_workflow_submit with a caller-owned canonical UUIDv7 and bounded source bundle; \
    use workflow status before retrying an outcome_unknown submission, and workflow cancel for idempotent cancellation. \
    A result with operation_status=completed is final even when detail_omitted=true; never retry it as an execution failure.";

const TASK_TOOL_INSTRUCTIONS: &str = " Use vyane_task_list, vyane_task_status, and vyane_task_cancel for your detached background dispatch tasks; \
    they return task metadata without the task text, paths, or raw errors, and cancel goes through the verified local cancel path.";

/// The MCP server. Holds one clone-cheap [`VyaneService`] and the macro-generated
/// tool router. Cloning is fine: `VyaneService` is itself `Clone` (everything
/// behind an `Arc`), and rmcp requires the handler to be `Clone + Send + Sync`.
#[derive(Clone)]
pub struct VyaneMcpServer {
    service: VyaneService,
    workflow_control: Option<Arc<dyn WorkflowControl>>,
    task_control: Option<Arc<dyn TaskControl>>,
    tool_router: ToolRouter<Self>,
}

const WORKFLOW_CONTROL_TOOLS: [&str; 3] = [
    "vyane_workflow_submit",
    "vyane_workflow_status",
    "vyane_workflow_cancel",
];

const TASK_CONTROL_TOOLS: [&str; 3] = ["vyane_task_list", "vyane_task_status", "vyane_task_cancel"];

/// Boxed future used by the object-safe workflow control boundary.
pub type WorkflowControlFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Narrow control-plane port supplied by the process that owns workflow
/// authentication and lifecycle. The MCP crate never discovers daemon state
/// or reads a control descriptor or bearer token itself.
pub trait WorkflowControl: Send + Sync {
    fn submit(
        &self,
        request: WorkflowSubmitRequest,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>>;

    fn status(
        &self,
        caller_id: WorkflowRunId,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>>;

    fn cancel(
        &self,
        caller_id: WorkflowRunId,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>>;
}

/// Fully bounded workflow submission passed to the injected control plane.
#[derive(Debug, Clone)]
pub struct WorkflowSubmitRequest {
    pub caller_id: WorkflowRunId,
    pub bundle: WorkflowSourceBundle,
    pub vars: BTreeMap<String, String>,
}

/// Public lifecycle projection. Deliberately excludes ownership, controller,
/// lease, authentication, paths, prompts, variables, step ids, target names,
/// and raw error fields. On success only, may include a single bounded answer
/// body (see `output` / `output_omitted`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkflowView {
    pub caller_id: WorkflowRunId,
    pub state: WorkflowState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<WorkflowFailureCode>,
    /// Present only when `state` is `succeeded` and the answer fits the bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// True when the run succeeded and an answer existed but was not projected
    /// (over the view byte bound or the outer tool serialization budget).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub output_omitted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowState {
    Queued,
    Running,
    Cancelling,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Interrupted,
}

impl WorkflowState {
    /// Stable snake_case token matching the serde rename for this workflow state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }
}

impl std::fmt::Display for WorkflowState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowFailureCode {
    DispatchFailed,
    SpawnFailed,
    Configuration,
    ControlUnavailable,
    WorkerLost,
    LeaseExpired,
    Cancelled,
    TimedOut,
    Internal,
}

impl WorkflowFailureCode {
    /// Stable snake_case token matching the serde rename for this failure code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DispatchFailed => "dispatch_failed",
            Self::SpawnFailed => "spawn_failed",
            Self::Configuration => "configuration",
            Self::ControlUnavailable => "control_unavailable",
            Self::WorkerLost => "worker_lost",
            Self::LeaseExpired => "lease_expired",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Internal => "internal",
        }
    }
}

impl std::fmt::Display for WorkflowFailureCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

const ISOLATION_UNSUPPORTED_MESSAGE: &str =
    "worktree isolation is not supported by the resident daemon";

/// Closed error taxonomy. Source messages cannot cross this boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowControlError {
    InvalidRequest,
    NotFound,
    Conflict,
    Unavailable,
    OutcomeUnknown,
    Internal,
    /// The request asks for worktree isolation, which the resident daemon
    /// does not provide. Nothing was submitted.
    IsolationUnsupported,
}

impl WorkflowControlError {
    /// Stable snake_case *kind* token matching the closed control surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::Unavailable => "unavailable",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::Internal => "internal",
            Self::IsolationUnsupported => "isolation_unsupported",
        }
    }
}

impl std::fmt::Display for WorkflowControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidRequest => "workflow request is invalid",
            Self::NotFound => "workflow was not found",
            Self::Conflict => "workflow request conflicts with existing state",
            Self::Unavailable => "workflow control is unavailable",
            Self::OutcomeUnknown => "workflow submission outcome is unknown",
            Self::Internal => "workflow operation failed",
            Self::IsolationUnsupported => ISOLATION_UNSUPPORTED_MESSAGE,
        })
    }
}

impl std::error::Error for WorkflowControlError {}

// ---- tool parameter schemas -------------------------------------------------
//
// rmcp normally derives the JSON Schema clients see from a
// `Parameters<T>` wrapper. We instead declare those same schemas explicitly
// and receive a raw `JsonObject`, because the stock extractor includes rejected
// string values in its protocol error. Optional fields use `#[serde(default)]`
// so the client may omit them. Field doc-comments become schema descriptions.

/// Arguments for `vyane_dispatch`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DispatchArgs {
    /// Task / prompt text to submit (at most 4 MiB of UTF-8 bytes).
    #[schemars(length(max = 4194304))]
    pub task: String,
    /// Target selector: a profile name, `provider/model`, or `auto` (at most 4096 bytes).
    /// Required unless `profile` or `harness` is provided.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub target: Option<String>,
    /// Named profile to dispatch against (mutually exclusive with `target`; at most 4096 bytes).
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub profile: Option<String>,
    /// Optional execution harness override (`claude-code`, `codex-cli`, `opencode`, `cursor-cli`,
    /// `grok-build`, `kimi-code`, `codebuddy`, `agy`, or `none` for direct HTTP; at most 4096 bytes).
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub harness: Option<String>,
    /// Optional model override (mutually exclusive with a `provider/model` `target`; at most 4096 bytes).
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub model: Option<String>,
    /// Working directory for harness runs. Ignored by direct-chat targets.
    /// At most 4096 UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub workdir: Option<String>,
    /// Sandbox level for harness runs: `read_only` (default when omitted unless profile sets `sandbox`), `write`, or `full`.
    #[serde(default)]
    pub sandbox: Option<String>,
    /// Optional session id to continue. At most 1024 UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 1024))]
    pub session: Option<String>,
    /// System prompt for direct HTTP, appended instructions for harnesses.
    /// At most 1 MiB of UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 1048576))]
    pub system: Option<String>,
    /// Per-attempt timeout in seconds. Absent = no timeout.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Free-form `key=value` ledger labels. Routing result labels are reserved.
    /// At most 128 labels, routing hints included. A key is at most 256 bytes
    /// without surrounding whitespace or control characters; a value is one
    /// line without control characters.
    #[serde(default)]
    #[schemars(length(max = 128), inner(length(max = 2097409)))]
    pub labels: Vec<String>,
    /// Auto-routing stage hint (for example `implementation` or `review`).
    /// At most 4096 UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub route_stage: Option<String>,
    /// Auto-routing tier override: `economy`, `mainline`, or `frontier`.
    /// At most 4096 UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub route_tier: Option<String>,
    /// Auto-routing tags, in priority order. At most 256 tags, each at most 4096 bytes.
    #[serde(default)]
    #[schemars(length(max = 256), inner(length(max = 4096)))]
    pub route_tags: Vec<String>,
    /// Restrict auto-routing to these profile names. At most 256 names, each at most 4096 bytes.
    #[serde(default)]
    #[schemars(length(max = 256), inner(length(max = 4096)))]
    pub route_candidates: Vec<String>,
    /// Hard guard for auto-routing. Set false to forbid frontier profiles and
    /// frontier failover legs.
    #[serde(default)]
    pub allow_frontier: Option<bool>,
    /// Reasoning effort for this run: `low`, `medium`, `high`, `xhigh`, or
    /// `max`. Overrides the profile default. A single named CLI-harness target
    /// that cannot map the level returns invalid_argument before anything
    /// runs. For `auto` and failover chains each leg follows the profile
    /// effort rules: a harness that maps no effort drops it, and a primary
    /// outside its harness's levels fails.
    #[serde(default)]
    #[schemars(with = "Option<EffortLevel>")]
    pub effort: Option<String>,
}

/// Arguments for `vyane_broadcast`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BroadcastArgs {
    /// Task / prompt text submitted to every target (at most 4 MiB of UTF-8 bytes).
    #[schemars(length(max = 4194304))]
    pub task: String,
    /// Comma-separated target list; each is a profile or `provider/model`.
    /// The whole string is at most 64 KiB, and each selector is at most 4096 bytes.
    #[schemars(length(max = 65536))]
    pub targets: String,
    /// Working directory for harness runs. At most 4096 UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 4096))]
    pub workdir: Option<String>,
    /// Sandbox level: `read_only` (default), `write`, or `full`.
    #[serde(default)]
    pub sandbox: Option<String>,
    /// System prompt for direct HTTP, appended instructions for harnesses.
    /// At most 1 MiB of UTF-8 bytes when set.
    #[serde(default)]
    #[schemars(length(max = 1048576))]
    pub system: Option<String>,
    /// Per-attempt timeout in seconds. Absent = no timeout.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Reasoning effort for every target: `low`, `medium`, `high`, `xhigh`,
    /// or `max`. Overrides profile defaults. Each target follows the profile
    /// effort rules, so a target whose harness cannot take the level reports
    /// its own error item.
    #[serde(default)]
    #[schemars(with = "Option<EffortLevel>")]
    pub effort: Option<String>,
}

/// Arguments for `vyane_roundtable`.
///
/// The stance prompt is fixed by the service runner. Host paths, workdirs, and
/// a caller-supplied system prompt are not fields of this object.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoundtableArgs {
    /// Topic posed to every participant. It is not returned. At most 8192 UTF-8 bytes.
    #[schemars(length(min = 1, max = 8192))]
    pub task: String,
    /// Two to eight participant specs: `id=provider/model` or `id=provider/model@role`.
    /// Each spec is one selector, not a host path.
    #[schemars(length(min = 2, max = 8), inner(length(min = 1, max = 512)))]
    pub targets: Vec<String>,
    /// Rounds to allow, from 1 through 8. Omitted means 1.
    #[serde(default)]
    #[schemars(range(min = 1, max = 8))]
    pub max_rounds: Option<u32>,
    /// Support votes required to converge. Omitted means every target.
    /// Must be from 1 through the target count.
    #[serde(default)]
    #[schemars(range(min = 1, max = 8))]
    pub converge_threshold: Option<u32>,
}

/// Arguments for `vyane_decompose`.
///
/// Host paths, workdirs, sandbox levels, and a caller-supplied system prompt
/// are not fields of this object. Every step runs read-only.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecomposeArgs {
    /// Original task. Required unless `plan` is set. It is used in the planner
    /// and merge prompts and is never returned. At most 65536 UTF-8 bytes.
    #[serde(default)]
    #[schemars(length(min = 1, max = 65536))]
    pub task: Option<String>,
    /// Worker target for every subtask: a profile name or `provider/model`.
    /// Required unless `dry_run` is true. At most 128 bytes, no whitespace.
    #[serde(default)]
    #[schemars(length(min = 1, max = 128))]
    pub target: Option<String>,
    /// Planner target when no `plan` is supplied. Omitted means `target`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 128))]
    pub planner: Option<String>,
    /// Target for one merge step after every subtask succeeds.
    #[serde(default)]
    #[schemars(length(min = 1, max = 128))]
    pub synthesizer: Option<String>,
    /// Caller-supplied plan. When set, no planner step runs.
    #[serde(default)]
    pub plan: Option<DecomposePlanArgs>,
    /// Validate `plan` and return the layer preview without running any step.
    /// Requires `plan`.
    #[serde(default)]
    pub dry_run: bool,
    /// Subtask cap, from 1 through 16. Omitted means 16.
    #[serde(default)]
    #[schemars(range(min = 1, max = 16))]
    pub max_subtasks: Option<usize>,
    /// Dependency layer cap, from 1 through 8. Omitted means 8.
    #[serde(default)]
    #[schemars(range(min = 1, max = 8))]
    pub max_layers: Option<usize>,
    /// Subtasks in flight at once within one layer, from 1 through 8.
    /// Omitted means 4.
    #[serde(default)]
    #[schemars(range(min = 1, max = 8))]
    pub max_concurrency: Option<usize>,
    /// Whether a subtask prompt includes the bounded outputs of the subtasks
    /// it depends on. Omitted means true. False keeps every subtask prompt
    /// independent of upstream outputs; the layer order is unchanged.
    #[serde(default)]
    pub dependency_context: Option<bool>,
}

/// Arguments for `vyane_collaborate`.
///
/// Host paths, workdirs, sandbox levels, owners, and a caller-supplied system
/// prompt are not fields of this object. Every turn runs read-only. `Debug`
/// reports sizes and counts only, never the task or a participant.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CollaborateArgs {
    /// Task sent to every participant. It is never returned. At most 65536
    /// UTF-8 bytes.
    #[schemars(length(min = 1, max = 65536))]
    pub task: String,
    /// Collaboration pattern: `review`, `consensus`, or `debate`. Omitted
    /// means `review`. `consensus` and `debate` need two participants.
    #[serde(default)]
    #[schemars(length(min = 1, max = 16))]
    pub pattern: Option<String>,
    /// One to sixteen distinct participants, each `provider/model`. Each one
    /// must resolve to exactly one configured direct target without a harness.
    #[schemars(length(min = 1, max = 16), inner(length(min = 3, max = 256)))]
    pub participants: Vec<String>,
    /// Rounds to allow, from 1 through 16. Omitted means 4.
    #[serde(default)]
    #[schemars(range(min = 1, max = 16))]
    pub max_rounds: Option<u32>,
    /// Whether later rounds include bounded summaries of earlier replies.
    /// Omitted means true.
    #[serde(default)]
    pub round_context: Option<bool>,
    /// Validate and return the preview without calling any model. Omitted
    /// means false.
    #[serde(default)]
    pub dry_run: Option<bool>,
}

impl std::fmt::Debug for CollaborateArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CollaborateArgs")
            .field("task_bytes", &self.task.len())
            .field("pattern_set", &self.pattern.is_some())
            .field("participants", &self.participants.len())
            .field("max_rounds", &self.max_rounds)
            .field("round_context", &self.round_context)
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

/// A decomposition plan supplied by the caller.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecomposePlanArgs {
    /// Accepted so a saved plan can be passed back; ignored.
    #[serde(default)]
    pub should_decompose: Option<bool>,
    /// Subtasks, run in dependency layers.
    #[schemars(length(min = 1, max = 16))]
    pub subtasks: Vec<DecomposeSubtaskArgs>,
    /// Accepted so a saved plan can be passed back; ignored and never returned.
    #[serde(default)]
    #[schemars(length(max = 65536))]
    pub raw_response: Option<String>,
}

/// One subtask of a supplied plan.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecomposeSubtaskArgs {
    /// Short unique name used by `depends_on`. At most 128 UTF-8 bytes.
    #[schemars(length(min = 1, max = 128))]
    pub name: String,
    /// Instructions for this subtask. Never returned. At most 16384 UTF-8 bytes.
    #[schemars(length(min = 1, max = 16384))]
    pub task: String,
    /// Provider hint. Omitted means `auto`. Every subtask runs on `target`.
    #[serde(default)]
    #[schemars(length(max = 128))]
    pub provider: Option<String>,
    /// Names that must finish first. At most 16 entries.
    #[serde(default)]
    #[schemars(length(max = 16), inner(length(min = 1, max = 128)))]
    pub depends_on: Vec<String>,
}

/// Arguments for `vyane_history`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoryArgs {
    /// Return counts for all matching runs. Cannot be combined with an explicit limit.
    #[serde(default)]
    pub stats: bool,
    /// Maximum records to return. Defaults to 20; valid range is 1..=1000.
    #[serde(default = "default_history_limit")]
    pub limit: usize,
    /// Filter by run status: `success`, `error`, `timeout`, `cancelled`, or `interrupted`.
    #[serde(default)]
    pub status: Option<String>,
    /// Filter by provider id.
    #[serde(default)]
    pub provider: Option<String>,
    /// Include runs started at or after this RFC 3339 timestamp (with timezone).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// Include runs started at or before this RFC 3339 timestamp (with timezone).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub until: Option<chrono::DateTime<chrono::Utc>>,
}

/// Arguments for `vyane_feedback`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FeedbackArgs {
    /// Id of one of your runs.
    #[schemars(length(min = 1, max = 256))]
    pub run_id: String,
    /// Rating from 1 (worst) to 5 (best).
    #[schemars(range(min = 1, max = 5))]
    pub rating: u8,
    /// `human` (default) or `auto:<rule>` with a lowercase rule name.
    #[serde(default)]
    #[schemars(length(min = 1, max = 64))]
    pub source: Option<String>,
}

/// Arguments for `vyane_outcomes`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OutcomesArgs {
    /// Comma-separated 1-4 distinct dimensions from provider, protocol,
    /// harness, model, effort, profile, status. Defaults to
    /// `provider,harness,model,effort`.
    #[serde(default)]
    #[schemars(length(min = 1, max = 256))]
    pub group_by: Option<String>,
    /// Filter by provider id.
    #[serde(default)]
    pub provider: Option<String>,
    /// Filter by run status: `success`, `error`, `timeout`, `cancelled`, or `interrupted`.
    #[serde(default)]
    pub status: Option<String>,
    /// Include runs started at or after this RFC 3339 timestamp (with timezone).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    /// Include runs started at or before this RFC 3339 timestamp (with timezone).
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    /// Count `auto:<rule>` ratings for runs without a human rating.
    #[serde(default)]
    pub include_auto_ratings: bool,
}

/// One bounded route tag or candidate profile name.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RouteValue(#[schemars(length(min = 1, max = 256))] pub String);

/// Arguments for `vyane_route`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RouteArgs {
    /// Task text used only as router input. It is never returned by the tool.
    #[schemars(length(min = 1, max = 65536))]
    pub task: String,
    /// Optional workflow stage hint.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub stage: Option<String>,
    /// Number of changed files, when known.
    #[serde(default)]
    #[schemars(range(max = 1000000))]
    pub changed_files: Option<usize>,
    /// Number of dependency edges affected, when known.
    #[serde(default)]
    #[schemars(range(max = 1000000))]
    pub dependency_edges: Option<usize>,
    /// Retry count for the current task, when known.
    #[serde(default)]
    #[schemars(range(max = 1000000))]
    pub retry_count: Option<usize>,
    /// Explicit routing tier: `economy`, `mainline`, or `frontier`.
    #[serde(default)]
    #[schemars(length(max = 256))]
    pub tier: Option<String>,
    /// Additional routing tags. Raw tags are not returned by the tool.
    #[serde(default)]
    #[schemars(length(max = 64))]
    pub tags: Vec<RouteValue>,
    /// Restrict routing to these configured profile names.
    #[serde(default)]
    #[schemars(length(max = 64))]
    pub candidates: Vec<RouteValue>,
    /// Whether frontier profiles may be selected. Defaults to true.
    #[serde(default)]
    pub allow_frontier: Option<bool>,
}

/// Strict arguments for `vyane_check`. An empty object keeps the static-only
/// report unchanged.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckArgs {
    /// Also return a path-free `capabilities` object: host sandbox backends,
    /// rules-manifest section counts and digest, and per-profile transport
    /// identity tokens. Defaults to false.
    #[serde(default)]
    pub include_capabilities: bool,
}

/// One in-memory prompt source included in a workflow submission.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowPromptSourceArgs {
    /// Canonical relative `/`-separated path declared by the workflow.
    #[schemars(length(min = 1, max = 4096))]
    pub path: String,
    /// UTF-8 prompt content.
    #[schemars(length(max = 4194304))]
    pub content: String,
}

/// Arguments for static compilation; no filesystem lookup or execution.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowPlanArgs {
    /// Declarative workflow TOML source (1 to 1 MiB of UTF-8 bytes).
    #[schemars(length(min = 1, max = 1048576))]
    pub workflow_toml: String,
    /// All referenced prompt files, supplied in memory; no host files are read.
    #[serde(default)]
    #[schemars(length(max = 128))]
    pub prompt_files: Vec<WorkflowPromptSourceArgs>,
}

/// Arguments for `vyane_workflow_submit`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSubmitArgs {
    /// Caller-selected canonical lowercase UUIDv7. Reuse only when retrying the
    /// identical intended submission after an indeterminate outcome.
    #[schemars(length(min = 36, max = 36))]
    pub caller_id: String,
    /// Declarative workflow TOML source.
    #[schemars(length(min = 1, max = 1048576))]
    pub workflow_toml: String,
    /// Prompt files referenced by the workflow.
    #[serde(default)]
    #[schemars(length(max = 128))]
    pub prompt_files: Vec<WorkflowPromptSourceArgs>,
    /// Workflow template variables.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
}

/// Arguments for `vyane_session_inspect`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionInspectArgs {
    /// Saved session id in the local owner scope.
    #[schemars(length(min = 1, max = 1024))]
    pub session_id: String,
}

/// Arguments for `vyane_task_list`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskListArgs {
    /// Most tasks to return, newest first: 1 through 200. Absent means 50.
    #[serde(default)]
    #[schemars(range(min = 1, max = 200))]
    pub limit: Option<usize>,
}

/// Reasoning-effort level.
// Schema only: the `effort` argument is still parsed with `Effort`'s
// `FromStr`, so a rejected value gets a fixed message.
#[derive(JsonSchema)]
#[schemars(rename_all = "lowercase")]
#[allow(dead_code)]
enum EffortLevel {
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

/// Arguments shared by task status and cancellation.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskIdArgs {
    /// Canonical lowercase UUID of one of your background tasks.
    #[schemars(length(min = 36, max = 36))]
    pub id: String,
}

/// Arguments shared by workflow status and cancellation.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkflowIdArgs {
    /// Canonical lowercase UUIDv7 workflow caller id.
    #[schemars(length(min = 36, max = 36))]
    pub caller_id: String,
}

fn default_history_limit() -> usize {
    20
}

impl Default for HistoryArgs {
    fn default() -> Self {
        Self {
            limit: default_history_limit(),
            status: None,
            provider: None,
            since: None,
            until: None,
            stats: false,
        }
    }
}

const MAX_HISTORY_LIMIT: usize = 1_000;
const MAX_FEEDBACK_RUN_ID_BYTES: usize = 256;
const MAX_FEEDBACK_SOURCE_BYTES: usize = 64;
const MAX_BROADCAST_TARGETS: usize = 64;
const MAX_BROADCAST_TARGETS_BYTES: usize = 64 * 1024;
const MAX_WORKFLOW_TOML_BYTES: usize = WORKFLOW_SOURCE_MAX_TOML_BYTES;
const MAX_WORKFLOW_PROMPT_BYTES: usize = WORKFLOW_SOURCE_MAX_PROMPT_BYTES;
const MAX_WORKFLOW_SOURCE_BYTES: usize = WORKFLOW_SOURCE_MAX_TOTAL_BYTES;
const MAX_WORKFLOW_SOURCES: usize = WORKFLOW_SOURCE_MAX_ENTRIES;
const MAX_WORKFLOW_SOURCE_PATH_BYTES: usize = WORKFLOW_SOURCE_MAX_PATH_BYTES;
const MAX_WORKFLOW_VARS: usize = 128;
const MAX_WORKFLOW_VAR_KEY_BYTES: usize = 256;
const MAX_WORKFLOW_VAR_VALUE_BYTES: usize = 1024 * 1024;
const MAX_WORKFLOW_VARS_BYTES: usize = 4 * 1024 * 1024;
/// Dispatch and broadcast string caps. Each one matches the workflow plan
/// field a direct execution argument stands in for: task for prompt, system,
/// workdir, target, and route hints. Route values use the workflow target cap.
const MAX_EXECUTION_TASK_BYTES: usize = WORKFLOW_PLAN_MAX_PROMPT_BYTES;
const MAX_EXECUTION_SYSTEM_BYTES: usize = WORKFLOW_PLAN_MAX_SYSTEM_BYTES;
const MAX_EXECUTION_WORKDIR_BYTES: usize = WORKFLOW_PLAN_MAX_WORKDIR_BYTES;
const MAX_EXECUTION_TARGET_BYTES: usize = WORKFLOW_PLAN_MAX_TARGET_BYTES;
const MAX_EXECUTION_ROUTE_VALUES: usize = WORKFLOW_PLAN_MAX_ROUTE_VALUES;
/// Session ids use the session store's own limit.
const MAX_EXECUTION_SESSION_BYTES: usize = vyane_core::SessionRef::MAX_ID_BYTES;
/// Labels use the shared dispatch label limits (the same parser serves CLI
/// `--label` and REST `labels`). One raw label is `key=value`.
const MAX_EXECUTION_LABELS: usize = vyane_service::MAX_LABELS;
const MAX_EXECUTION_LABEL_BYTES: usize =
    vyane_service::MAX_LABEL_KEY_BYTES + 1 + vyane_service::MAX_LABEL_VALUE_BYTES;
/// Hard cap for every non-diagnostic MCP success payload. Diagnostics keep a
/// smaller dedicated budget below. Oversized content is replaced by a stable
/// limit error rather than being copied into one tool result.
const MAX_TOOL_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PublicErrorCode {
    InvalidArgument,
    ConfigInvalid,
    LimitExceeded,
    Cancelled,
    NotFound,
    Conflict,
    Unavailable,
    OutcomeUnknown,
    Internal,
    IsolationUnsupported,
}

/// Safe failure information allowed to cross the MCP boundary.
///
/// Both fields are selected from compile-time constants. In particular, this
/// type never stores the source error's display text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct SafeToolError {
    code: PublicErrorCode,
    message: &'static str,
}

#[derive(Serialize)]
struct ToolItems<T> {
    items: T,
}

#[derive(Serialize)]
struct SessionInspectResponse {
    session: SessionView,
}

#[derive(Serialize)]
struct TaskStatusResponse {
    task: TaskView,
}

#[derive(Serialize)]
struct DispatchToolOutput {
    operation_status: &'static str,
    record: RunView,
    output: Option<String>,
    output_omitted: bool,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct DispatchExecutionReceipt<'a> {
    operation_status: &'static str,
    receipt: RunReceipt<'a>,
    output_omitted: bool,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct RunReceipt<'a> {
    receipt_schema: u32,
    run_id: &'a str,
    run_status: RunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    terminal_error_kind: Option<ErrorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_chars: Option<u64>,
}

impl<'a> From<&'a RunView> for RunReceipt<'a> {
    fn from(view: &'a RunView) -> Self {
        Self {
            receipt_schema: 1,
            run_id: &view.run_id,
            run_status: view.status,
            terminal_error_kind: view.terminal_error_kind,
            output_chars: view.output_chars,
        }
    }
}

#[derive(Serialize)]
struct BroadcastToolOutput {
    operation_status: &'static str,
    items: Vec<BroadcastToolItem>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct BroadcastToolItem {
    target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<RunView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<SafeToolError>,
}

#[derive(Serialize)]
struct BroadcastExecutionReceipt<'a> {
    operation_status: &'static str,
    items: Vec<BroadcastReceiptItem<'a>>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct BroadcastReceiptItem<'a> {
    index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<RunReceipt<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<SafeToolError>,
    output_omitted: bool,
}

#[derive(Serialize)]
struct RoundtableToolOutput<'a> {
    operation_status: &'static str,
    consensus_state: RoundtableConsensusState,
    rounds: usize,
    participants: &'a [ParticipantStatus],
    transcript: &'a [RoundTranscript],
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<serde_json::Value>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct RoundtableReceipt {
    operation_status: &'static str,
    consensus_state: RoundtableConsensusState,
    rounds: usize,
    participant_count: usize,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct DecomposePreviewOutput {
    schema: &'static str,
    mode: &'static str,
    status: &'static str,
    plan_source: DecomposePlanSource,
    subtask_count: usize,
    layer_count: usize,
    layers: Vec<Vec<String>>,
    subtasks: Vec<DecomposePreviewEntry>,
}

#[derive(Serialize)]
struct DecomposePreviewEntry {
    name: String,
    layer: usize,
    provider: String,
    depends_on: Vec<String>,
}

#[derive(Serialize)]
struct DecomposeToolOutput<'a> {
    schema: &'static str,
    mode: &'static str,
    operation_status: &'static str,
    status: DecomposeStatus,
    plan_source: DecomposePlanSource,
    layer_count: usize,
    completed_layers: usize,
    layers: &'a [Vec<String>],
    subtasks: &'a [SubtaskOutcome],
    #[serde(skip_serializing_if = "Option::is_none")]
    synthesis_fault: Option<DecomposeStepFault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    merged_output: Option<&'a str>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct DecomposeReceipt {
    schema: &'static str,
    mode: &'static str,
    operation_status: &'static str,
    status: DecomposeStatus,
    plan_source: DecomposePlanSource,
    layer_count: usize,
    completed_layers: usize,
    subtask_count: usize,
    failed_subtask_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    synthesis_fault: Option<DecomposeStepFault>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct CollaborateParticipantEntry {
    provider: String,
    model: String,
    protocol: &'static str,
}

#[derive(Serialize)]
struct CollaboratePreviewOutput {
    schema: &'static str,
    mode: &'static str,
    status: &'static str,
    pattern: CollaborationPattern,
    max_rounds: u32,
    round_context: bool,
    sandbox: &'static str,
    participants: Vec<CollaborateParticipantEntry>,
}

#[derive(Serialize)]
struct CollaborateTurnEntry<'a> {
    round: u32,
    participant: String,
    outcome: RoundOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<&'a str>,
}

#[derive(Serialize)]
struct CollaborateToolOutput<'a> {
    schema: &'static str,
    mode: &'static str,
    operation_status: &'static str,
    status: CollaborationStatus,
    pattern: CollaborationPattern,
    round_context: bool,
    sandbox: &'static str,
    rounds_completed: u32,
    participants: Vec<CollaborateParticipantEntry>,
    turns: Vec<CollaborateTurnEntry<'a>>,
    detail_omitted: bool,
}

#[derive(Serialize)]
struct ToolErrorEnvelope {
    status: &'static str,
    error: SafeToolError,
}

impl SafeToolError {
    const fn invalid_argument(message: &'static str) -> Self {
        Self {
            code: PublicErrorCode::InvalidArgument,
            message,
        }
    }

    const fn from_kind(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::Config => Self {
                code: PublicErrorCode::ConfigInvalid,
                message: "vyane configuration is invalid",
            },
            ErrorKind::Cancelled => Self {
                code: PublicErrorCode::Cancelled,
                message: "operation was cancelled",
            },
            ErrorKind::NotFound | ErrorKind::Unsupported => Self {
                code: PublicErrorCode::InvalidArgument,
                message: "request contains an invalid argument",
            },
            _ => Self {
                code: PublicErrorCode::Internal,
                message: "operation failed",
            },
        }
    }

    const fn from_diagnostic_kind(kind: DiagnosticErrorKind) -> Self {
        match kind {
            DiagnosticErrorKind::InvalidInput => Self {
                code: PublicErrorCode::InvalidArgument,
                message: "request contains an invalid argument",
            },
            DiagnosticErrorKind::ConfigInvalid => Self {
                code: PublicErrorCode::ConfigInvalid,
                message: "vyane configuration is invalid",
            },
            DiagnosticErrorKind::BudgetExceeded => Self::diagnostic_limit(),
        }
    }

    const fn diagnostic_limit() -> Self {
        Self {
            code: PublicErrorCode::LimitExceeded,
            message: "diagnostic safety limit exceeded",
        }
    }

    const fn run_not_found() -> Self {
        Self {
            code: PublicErrorCode::NotFound,
            message: "run was not found",
        }
    }

    const fn session_not_found() -> Self {
        Self {
            code: PublicErrorCode::NotFound,
            message: "session not found",
        }
    }

    const fn session_storage_unavailable() -> Self {
        Self {
            code: PublicErrorCode::Internal,
            message: "session storage unavailable",
        }
    }

    const fn invalid_feedback_source() -> Self {
        Self::invalid_argument("source must be human or auto:<rule> with a lowercase rule name")
    }

    const fn output_limit() -> Self {
        Self {
            code: PublicErrorCode::LimitExceeded,
            message: "tool result safety limit exceeded",
        }
    }

    const fn unsupported_effort() -> Self {
        Self::invalid_argument("effort level is not supported by the target harness")
    }

    fn task_control(error: TaskControlError) -> Self {
        // Kind-only; no task ids or source errors.
        tracing::warn!(
            error = error.as_str(),
            "task control error mapped to public MCP error"
        );
        match error {
            TaskControlError::NotFound => Self {
                code: PublicErrorCode::NotFound,
                message: "task was not found",
            },
            TaskControlError::Unavailable => Self {
                code: PublicErrorCode::Unavailable,
                message: "task control is unavailable",
            },
            TaskControlError::CancelTimedOut => Self {
                code: PublicErrorCode::Unavailable,
                message: "task cancellation did not finish within its time limit",
            },
            TaskControlError::Internal => Self {
                code: PublicErrorCode::Internal,
                message: "task operation failed",
            },
        }
    }

    fn workflow_control(error: WorkflowControlError) -> Self {
        // Kind-only; no free-form request bodies or run ids (WP-335).
        tracing::warn!(
            error = error.as_str(),
            "workflow control error mapped to public MCP error"
        );
        match error {
            WorkflowControlError::InvalidRequest => Self {
                code: PublicErrorCode::InvalidArgument,
                message: "workflow request is invalid",
            },
            WorkflowControlError::NotFound => Self {
                code: PublicErrorCode::NotFound,
                message: "workflow was not found",
            },
            WorkflowControlError::Conflict => Self {
                code: PublicErrorCode::Conflict,
                message: "workflow request conflicts with existing state",
            },
            WorkflowControlError::Unavailable => Self {
                code: PublicErrorCode::Unavailable,
                message: "workflow control is unavailable",
            },
            WorkflowControlError::OutcomeUnknown => Self {
                code: PublicErrorCode::OutcomeUnknown,
                message: "workflow submission outcome is unknown",
            },
            WorkflowControlError::Internal => Self {
                code: PublicErrorCode::Internal,
                message: "workflow operation failed",
            },
            WorkflowControlError::IsolationUnsupported => Self {
                code: PublicErrorCode::IsolationUnsupported,
                message: ISOLATION_UNSUPPORTED_MESSAGE,
            },
        }
    }
}

#[tool_router]
impl VyaneMcpServer {
    pub fn new(service: VyaneService) -> Self {
        Self {
            service,
            workflow_control: None,
            task_control: None,
            tool_router: Self::enabled_tool_router(false, false),
        }
    }

    /// Create a server with the three workflow control tools enabled.
    pub fn with_workflow_control(
        service: VyaneService,
        workflow_control: Arc<dyn WorkflowControl>,
    ) -> Self {
        Self {
            service,
            workflow_control: Some(workflow_control),
            task_control: None,
            tool_router: Self::enabled_tool_router(true, false),
        }
    }

    /// Enable the three background-task tools (`vyane_task_list`,
    /// `vyane_task_status`, `vyane_task_cancel`) backed by `task_control`.
    #[must_use]
    pub fn with_task_control(mut self, task_control: Arc<dyn TaskControl>) -> Self {
        self.task_control = Some(task_control);
        self.tool_router = Self::enabled_tool_router(self.workflow_control.is_some(), true);
        self
    }

    fn enabled_tool_router(workflow: bool, tasks: bool) -> ToolRouter<Self> {
        let mut tool_router = Self::tool_router();
        if !workflow {
            for name in WORKFLOW_CONTROL_TOOLS {
                tool_router.map.remove(name);
            }
        }
        if !tasks {
            for name in TASK_CONTROL_TOOLS {
                tool_router.map.remove(name);
            }
        }
        tool_router
    }

    /// Dispatch a single task to one resolved target chain.
    ///
    /// Returns `{ "record": RunView, "output": Option<String> }` on success,
    /// or the module-level safe error envelope when dispatch itself failed.
    /// A recorded-but-failed run still returns an allowlisted view, never the
    /// durable prompt/path/label/error fields. If the completed result exceeds
    /// the tool budget, a bounded receipt preserves the run id and completion
    /// status with `detail_omitted=true`.
    #[tool(
        description = "Dispatch a task to a configured target (profile name, provider/model, or auto). Auto routing accepts stage/tier/tags/candidates and an allow_frontier hard guard. Returns operation_status=completed with the run record and output, or a bounded run receipt with detail_omitted=true if the completed result is too large; never retry a completed receipt.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<DispatchArgs>()
    )]
    async fn vyane_dispatch(
        &self,
        arguments: JsonObject,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let args: DispatchArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        if let Err(error) = validate_dispatch_inputs(&args) {
            return Ok(error_json(error));
        }
        let sandbox = match parse_optional_sandbox(args.sandbox.as_deref()) {
            Ok(sandbox) => sandbox,
            Err(message) => {
                return Ok(error_json(SafeToolError::invalid_argument(message)));
            }
        };
        let effort = match parse_effort(args.effort.as_deref()) {
            Ok(effort) => effort,
            Err(error) => return Ok(error_json(error)),
        };
        let labels = dispatch_labels(&args);
        let target = resolve_mcp_dispatch_target(&args);
        let params = DispatchParams {
            task: args.task,
            target,
            harness: args.harness,
            model: args.model,
            workdir: args.workdir.map(Into::into),
            sandbox,
            session: args.session,
            system: args.system,
            timeout_secs: args.timeout_secs,
            labels,
            effort,
        };
        if let Err(error) = self.service.plan_and_validate_dispatch_admission(&params) {
            return Ok(error_json(classify_service_error(&error)));
        }
        match self.service.dispatch(params, cancel).await {
            Ok(outcome) => {
                let payload = DispatchToolOutput {
                    operation_status: "completed",
                    record: RunView::from(outcome.record),
                    output: outcome.output,
                    output_omitted: false,
                    detail_omitted: false,
                };
                let fallback = DispatchExecutionReceipt {
                    operation_status: "completed",
                    receipt: RunReceipt::from(&payload.record),
                    output_omitted: payload.output.is_some(),
                    detail_omitted: true,
                };
                Ok(execution_success_json(&payload, &fallback))
            }
            Err(error) => Ok(error_json(classify_service_error(&error))),
        }
    }

    /// Fan one task out to several targets concurrently. Returns an array of
    /// `{ "target", "record"?, "output"?, "error"? }` objects, one per selector
    /// in input order.
    #[tool(
        description = "Run one task against up to 64 targets concurrently. Pass targets as a comma-separated string of profiles or provider/model pairs. Oversized completed results return index-aligned run receipts with operation_status=completed and detail_omitted=true; never retry a completed receipt.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<BroadcastArgs>()
    )]
    async fn vyane_broadcast(
        &self,
        arguments: JsonObject,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let args: BroadcastArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        if let Err(error) = validate_broadcast_inputs(&args) {
            return Ok(error_json(error));
        }
        let sandbox = match parse_sandbox(args.sandbox.as_deref()) {
            Ok(sandbox) => sandbox,
            Err(message) => {
                return Ok(error_json(SafeToolError::invalid_argument(message)));
            }
        };
        let effort = match parse_effort(args.effort.as_deref()) {
            Ok(effort) => effort,
            Err(error) => return Ok(error_json(error)),
        };
        let params = BroadcastParams {
            task: args.task,
            targets: args.targets,
            workdir: args.workdir.map(Into::into),
            sandbox,
            system: args.system,
            timeout_secs: args.timeout_secs,
            labels: Vec::new(),
            effort,
        };
        match self.service.broadcast(params, cancel).await {
            Ok(results) => {
                let items = results
                    .into_iter()
                    .map(|(selector, result)| match result {
                        Ok(outcome) => BroadcastToolItem {
                            target: selector,
                            record: Some(RunView::from(outcome.record)),
                            output: outcome.output,
                            status: None,
                            error: None,
                        },
                        Err(error) => broadcast_error_item(selector, &error),
                    })
                    .collect::<Vec<_>>();
                let payload = BroadcastToolOutput {
                    operation_status: "completed",
                    items,
                    detail_omitted: false,
                };
                let receipt = BroadcastExecutionReceipt {
                    operation_status: "completed",
                    items: payload
                        .items
                        .iter()
                        .enumerate()
                        .map(|(index, item)| BroadcastReceiptItem {
                            index,
                            receipt: item.record.as_ref().map(RunReceipt::from),
                            error: item.error,
                            output_omitted: item.output.is_some(),
                        })
                        .collect(),
                    detail_omitted: true,
                };
                Ok(execution_success_json(&payload, &receipt))
            }
            Err(error) => Ok(error_json(classify_service_error(&error))),
        }
    }

    /// Collect bounded stances and return the consensus verdict.
    ///
    /// The topic is not part of the result. A finished table is
    /// `operation_status=completed` even when the transcript is replaced by a
    /// receipt.
    #[tool(
        description = "Run a bounded consensus roundtable for 2 to 8 targets (id=provider/model or id=provider/model@role). max_rounds is 1 through 8 and converge_threshold is the support votes required. The stance prompt is fixed; host paths and workdirs are rejected. Returns operation_status=completed with the verdict, or a receipt with detail_omitted=true when the transcript exceeds the tool budget. Never retry a completed receipt.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<RoundtableArgs>()
    )]
    async fn vyane_roundtable(
        &self,
        arguments: JsonObject,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let args: RoundtableArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let request = match roundtable_request(args) {
            Ok(request) => request,
            Err(error) => return Ok(error_json(error)),
        };
        if vyane_service::harness_backed_roundtable_participant(
            &self.service.config().config,
            &request.participants,
        )
        .is_some()
        {
            return Ok(error_json(SafeToolError::invalid_argument(
                vyane_service::ROUNDTABLE_HARNESS_PARTICIPANT,
            )));
        }
        let executor = ServiceRoundtableExecutor::new(&self.service, cancel.clone());
        match RoundtableRunner::new(executor).run(request, cancel).await {
            Ok(outcome) => Ok(roundtable_success_json(&outcome)),
            Err(error) => Ok(error_json(roundtable_public_error(error))),
        }
    }

    /// Split one task into dependency layers and run them.
    ///
    /// Every argument and a supplied plan are checked before any step runs.
    /// `dry_run` stops after that check and never calls a model. The task,
    /// subtask instructions, and planner reply are not part of the result.
    #[tool(
        description = "Run an opt-in layered decomposition. Supply a plan (subtasks with name, task, optional provider hint and depends_on) or a task for a planner target; every subtask runs read-only on target, layer by layer, and a synthesizer may merge the results. dry_run=true with a plan validates it and returns the layer preview without calling any model. Invalid, cyclic, or oversized plans are rejected before any step. The task and subtask instructions are never returned. Returns operation_status=completed with status completed, subtask_failed, synthesis_failed, or cancelled, or a receipt with detail_omitted=true when outputs exceed the tool budget. Never retry a completed receipt.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<DecomposeArgs>()
    )]
    async fn vyane_decompose(
        &self,
        arguments: JsonObject,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let args: DecomposeArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let (request, source) = match decompose_check(args) {
            Ok(DecomposeChecked::Preview(preview)) => return Ok(success_json(&preview)),
            Ok(DecomposeChecked::Run { request, source }) => (request, source),
            Err(error) => return Ok(error_json(error)),
        };
        let executor = ServiceDecomposeExecutor::new(&self.service, cancel.clone());
        match DecomposeRunner::new(executor).run(*request, cancel).await {
            Ok(report) => Ok(decompose_success_json(&report)),
            Err(error) => Ok(error_json(decompose_public_error(error, source))),
        }
    }

    /// Run a bounded review, consensus, or debate across direct targets.
    ///
    /// Every argument is checked, each participant is resolved from
    /// configuration, and the session is built in memory before any model
    /// call. `dry_run` stops after that check. The task and every prompt are
    /// not part of the result.
    #[tool(
        description = "Run an opt-in bounded collaboration. pattern is review (default), consensus, or debate; participants are 1 to 16 distinct provider/model direct targets (consensus and debate need 2); max_rounds is 1 through 16 (default 4); round_context (default true) passes bounded earlier replies into later rounds. Every turn runs read-only and must end with a VERDICT line. dry_run=true validates and returns the preview without calling any model. The task and prompts are never returned. Returns operation_status=completed with status converged, stopped, or max_rounds_reached, or a receipt with detail_omitted=true when replies exceed the tool budget. Never retry a completed receipt.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<CollaborateArgs>()
    )]
    async fn vyane_collaborate(
        &self,
        arguments: JsonObject,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        let args: CollaborateArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let dry_run = args.dry_run.unwrap_or(false);
        let request = match collaborate_check(args)
            .and_then(|shape| collaborate_resolve(&self.service, shape))
        {
            Ok(request) => request,
            Err(error) => return Ok(error_json(error)),
        };
        if dry_run {
            return Ok(success_json(&collaborate_preview(&request)));
        }
        let executor = ServiceCollaborationExecutor::new(&self.service, cancel.clone());
        match CollaborationRunner::new(executor)
            .run(&request, &cancel)
            .await
        {
            Ok(result) => Ok(collaborate_success_json(&result, &request)),
            Err(error) => Ok(error_json(collaborate_run_error(error))),
        }
    }

    /// Query the run ledger (most-recent-first).
    #[tool(
        description = "Query recent run records from the ledger. Returns { items: [...] }, most recent first. With stats=true, returns counts by status and provider for all matches, including percentage success rates; omit limit.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<HistoryArgs>()
    )]
    async fn vyane_history(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let explicit_limit = arguments.contains_key("limit");
        let args: HistoryArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let stats = args.stats;
        if stats && explicit_limit {
            return Ok(error_json(SafeToolError::invalid_argument(
                "stats cannot be combined with limit",
            )));
        }
        let filter = match history_filter(args) {
            Ok(filter) => filter,
            Err(error) => return Ok(error_json(error)),
        };
        if stats {
            return match self.service.history_stats(filter).await {
                Ok(counts) => Ok(success_json(&counts)),
                Err(error) => Ok(error_json(classify_service_error(&error))),
            };
        }
        match self.service.history_views(filter).await {
            Ok(records) => Ok(success_json(&ToolItems { items: records })),
            Err(error) => Ok(error_json(classify_service_error(&error))),
        }
    }

    /// Record a 1-5 rating for one of the caller's runs.
    #[tool(
        description = "Rate one of your runs from 1 (worst) to 5 (best). source is human (default) or auto:<rule>. The latest rating per run and source wins; no comment is stored. A run that does not exist or belongs to someone else returns not_found. Ratings never change routing.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<FeedbackArgs>()
    )]
    async fn vyane_feedback(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: FeedbackArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        if !(1..=5).contains(&args.rating) {
            return Ok(error_json(SafeToolError::invalid_argument(
                "rating must be an integer from 1 to 5",
            )));
        }
        if args.run_id.is_empty() || args.run_id.len() > MAX_FEEDBACK_RUN_ID_BYTES {
            return Ok(error_json(SafeToolError::run_not_found()));
        }
        if args
            .source
            .as_ref()
            .is_some_and(|source| source.len() > MAX_FEEDBACK_SOURCE_BYTES)
        {
            return Ok(error_json(SafeToolError::invalid_feedback_source()));
        }
        match self
            .service
            .record_feedback(&args.run_id, args.rating, args.source.as_deref())
            .await
        {
            Ok(view) => Ok(success_json(&view)),
            Err(error) => Ok(error_json(classify_feedback_error(
                &error,
                SafeToolError::invalid_feedback_source(),
            ))),
        }
    }

    /// Group the caller's runs and report outcome statistics.
    #[tool(
        description = "Group your runs by provider, protocol, harness, model, effort, profile or status (1-4 dimensions) and return success, failover, duration, token, cost and average rating per group. Only human ratings count unless include_auto_ratings=true. Read-only; routing never reads it.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<OutcomesArgs>()
    )]
    async fn vyane_outcomes(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: OutcomesArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let group_by = match args.group_by.as_deref() {
            None => DEFAULT_OUTCOME_GROUP_BY.to_vec(),
            Some(raw) => match parse_outcome_group_by(raw) {
                Ok(group_by) => group_by,
                Err(_) => {
                    return Ok(error_json(SafeToolError::invalid_argument(
                        "group_by must name 1 to 4 distinct dimensions: provider, protocol, harness, model, effort, profile or status",
                    )));
                }
            },
        };
        if args
            .since
            .zip(args.until)
            .is_some_and(|(since, until)| since > until)
        {
            return Ok(error_json(SafeToolError::invalid_argument(
                "since must not be later than until",
            )));
        }
        let status = match args.status.as_deref() {
            None => None,
            Some(status) => match parse_status(status) {
                Ok(status) => Some(status),
                Err(message) => return Ok(error_json(SafeToolError::invalid_argument(message))),
            },
        };
        let filter = HistoryFilter {
            limit: None,
            status,
            provider: args.provider,
            since: args.since,
            until: args.until,
        };
        match self
            .service
            .outcomes(filter, group_by, args.include_auto_ratings)
            .await
        {
            Ok(report) => Ok(success_json(&report)),
            Err(error) => Ok(error_json(classify_feedback_error(
                &error,
                SafeToolError::invalid_argument("request contains an invalid argument"),
            ))),
        }
    }

    /// List saved sessions.
    #[tool(
        description = "List saved vyane sessions. Returns { items: [...] }.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<rmcp::model::EmptyObject>()
    )]
    async fn vyane_sessions(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        if !arguments.is_empty() {
            return Ok(error_json(SafeToolError::invalid_argument(
                "arguments do not match the tool schema",
            )));
        }
        match self.service.session_views().await {
            Ok(sessions) => Ok(success_json(&ToolItems { items: sessions })),
            Err(error) => Ok(error_json(classify_service_error(&error))),
        }
    }

    /// Inspect one saved session. The payload is redacted metadata only.
    #[tool(
        description = "Inspect one saved session in the local owner scope. Returns { session } with redacted metadata only: no transcript, owner, native runtime id, workdir, or secrets.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<SessionInspectArgs>()
    )]
    async fn vyane_session_inspect(
        &self,
        arguments: JsonObject,
    ) -> Result<CallToolResult, McpError> {
        let args: SessionInspectArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        if vyane_core::SessionRef::try_new(&args.session_id).is_err() {
            return Ok(error_json(SafeToolError::invalid_argument(
                "invalid session id",
            )));
        }
        match self.service.session(&args.session_id).await {
            Ok(Some(session)) => Ok(success_json(&SessionInspectResponse { session })),
            Ok(None) => Ok(error_json(SafeToolError::session_not_found())),
            Err(_) => Ok(error_json(SafeToolError::session_storage_unavailable())),
        }
    }

    /// Preview deterministic routing without dispatching or echoing the task.
    #[tool(
        description = "Preview deterministic routing without dispatching. Returns an allowlisted profile/provider/model/tier/effort summary and never returns the task or raw routing hints.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<RouteArgs>()
    )]
    async fn vyane_route(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: RouteArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let params = RoutePreviewParams {
            task: args.task,
            stage: args.stage,
            changed_files: args.changed_files,
            dependency_edges: args.dependency_edges,
            retry_count: args.retry_count,
            explicit_tier: args.tier,
            extra_tags: args.tags.into_iter().map(|value| value.0).collect(),
            candidate_profiles: args.candidates.into_iter().map(|value| value.0).collect(),
            allow_frontier: args.allow_frontier.unwrap_or(true),
        };
        match self.service.route_preview(params) {
            Ok(preview) => Ok(diagnostic_success_json(&preview)),
            Err(error) => Ok(error_json(classify_service_error(&error))),
        }
    }

    /// Return a static-only redacted configuration check. This does not make
    /// network requests, probe harness binaries, or spawn child processes.
    #[tool(
        description = "Check the already-loaded configuration using static resolution only. Returns redacted readiness summaries; no paths, endpoint URLs, environment names, secrets, or raw errors. With include_capabilities=true the same report adds a read-only capabilities object (scope=runtime_capabilities): host sandbox backends, whether a rules manifest is attached with its section counts and combined digest, and per-profile transport identity tokens with transport_supported. It is equally path-free and secret-free, and never probes the network or spawns a process.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<CheckArgs>()
    )]
    async fn vyane_check(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: CheckArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let report = match self.service.check_config() {
            Ok(report) => report,
            Err(error) => return Ok(error_json(classify_service_error(&error))),
        };
        if !args.include_capabilities {
            return Ok(diagnostic_success_json(&report));
        }
        let capabilities = capabilities::runtime_capabilities(&self.service, &report);
        Ok(diagnostic_success_json(
            &capabilities::CheckWithCapabilities {
                report,
                capabilities,
            },
        ))
    }

    /// Compile caller-owned sources without target resolution, template
    /// rendering, filesystem lookup, or workflow control-plane access.
    #[tool(
        description = "Compile caller-supplied workflow TOML and in-memory prompt_files into a static schema-v1 plan. Does not run, resolve targets, render templates, read host prompt files, or contact the daemon. The result includes supplied prompts, system text, and workdirs; it is not a redacted view or execution authorization. The digest is a drift checksum. Plans larger than 1 MiB return limit_exceeded.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<WorkflowPlanArgs>()
    )]
    async fn vyane_workflow_plan(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: WorkflowPlanArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let bundle = match workflow_source_bundle(args.workflow_toml, args.prompt_files) {
            Ok(bundle) => bundle,
            Err(error) => return Ok(error_json(error)),
        };
        match bundle.parse().and_then(|workflow| workflow.compile_plan()) {
            Ok(plan) => Ok(success_json(&plan)),
            Err(_) => Ok(error_json(SafeToolError::invalid_argument(
                "workflow sources cannot be compiled into a static plan",
            ))),
        }
    }

    /// Submit one bounded, self-contained workflow source bundle.
    #[tool(
        description = "Submit a bounded workflow source bundle using a caller-selected canonical UUIDv7. The response is a redacted lifecycle view; reuse caller_id only for an identical retry after an outcome_unknown result.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<WorkflowSubmitArgs>()
    )]
    async fn vyane_workflow_submit(
        &self,
        arguments: JsonObject,
    ) -> Result<CallToolResult, McpError> {
        let args: WorkflowSubmitArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let request = match workflow_submit_request(args) {
            Ok(request) => request,
            Err(error) => return Ok(error_json(error)),
        };
        let Some(control) = &self.workflow_control else {
            return Ok(error_json(SafeToolError::workflow_control(
                WorkflowControlError::Unavailable,
            )));
        };
        match control.submit(request).await {
            Ok(view) => Ok(workflow_view_success_json(&view)),
            Err(error) => Ok(error_json(SafeToolError::workflow_control(error))),
        }
    }

    /// Read one workflow's redacted lifecycle view.
    #[tool(
        description = "Return the redacted lifecycle state for one canonical UUIDv7 workflow caller id. Succeeded runs may include a bounded output or output_omitted=true.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<WorkflowIdArgs>()
    )]
    async fn vyane_workflow_status(
        &self,
        arguments: JsonObject,
    ) -> Result<CallToolResult, McpError> {
        let caller_id = match workflow_caller_id(arguments) {
            Ok(caller_id) => caller_id,
            Err(error) => return Ok(error_json(error)),
        };
        let Some(control) = &self.workflow_control else {
            return Ok(error_json(SafeToolError::workflow_control(
                WorkflowControlError::Unavailable,
            )));
        };
        match control.status(caller_id).await {
            Ok(view) => Ok(workflow_view_success_json(&view)),
            Err(error) => Ok(error_json(SafeToolError::workflow_control(error))),
        }
    }

    /// Request cancellation. Repeated requests are idempotent: an already
    /// cancelling or terminal workflow is returned as a successful view.
    #[tool(
        description = "Idempotently request cancellation for one canonical UUIDv7 workflow caller id. Cancelling and terminal states are successful responses.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<WorkflowIdArgs>()
    )]
    async fn vyane_workflow_cancel(
        &self,
        arguments: JsonObject,
    ) -> Result<CallToolResult, McpError> {
        let caller_id = match workflow_caller_id(arguments) {
            Ok(caller_id) => caller_id,
            Err(error) => return Ok(error_json(error)),
        };
        let Some(control) = &self.workflow_control else {
            return Ok(error_json(SafeToolError::workflow_control(
                WorkflowControlError::Unavailable,
            )));
        };
        match control.cancel(caller_id).await {
            Ok(view) => Ok(workflow_view_success_json(&view)),
            Err(error) => Ok(error_json(SafeToolError::workflow_control(error))),
        }
    }

    /// List the caller's detached background dispatch tasks.
    #[tool(
        description = "List your detached background dispatch tasks, newest first, at most limit (1-200, default 50). Returns { items: [...], truncated } with id, task_digest, target, state, timestamps, revision, ledger_run_id, failure_code and persistence; truncated=true means older tasks exist. Never the task text, paths, or raw errors.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<TaskListArgs>()
    )]
    async fn vyane_task_list(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let args: TaskListArgs = match parse_arguments(arguments) {
            Ok(args) => args,
            Err(error) => return Ok(error_json(error)),
        };
        let limit = args.limit.unwrap_or(DEFAULT_TASK_LIST_LIMIT);
        if !(1..=MAX_TASK_LIST_LIMIT).contains(&limit) {
            return Ok(error_json(SafeToolError::invalid_argument(
                "limit must be between 1 and 200",
            )));
        }
        let Some(control) = &self.task_control else {
            return Ok(error_json(SafeToolError::task_control(
                TaskControlError::Unavailable,
            )));
        };
        match control.list(limit).await {
            Ok(page) => Ok(success_json(&page)),
            Err(error) => Ok(error_json(SafeToolError::task_control(error))),
        }
    }

    /// Read one of the caller's background tasks.
    #[tool(
        description = "Return { task } for one of your detached background dispatch tasks by id. Another owner's task, or an id that is not a background dispatch task, is not_found. Never returns the task text, paths, or raw errors.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<TaskIdArgs>()
    )]
    async fn vyane_task_status(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let id = match task_id(arguments) {
            Ok(id) => id,
            Err(error) => return Ok(error_json(error)),
        };
        let Some(control) = &self.task_control else {
            return Ok(error_json(SafeToolError::task_control(
                TaskControlError::Unavailable,
            )));
        };
        match control.status(id).await {
            Ok(task) => Ok(success_json(&TaskStatusResponse { task })),
            Err(error) => Ok(error_json(SafeToolError::task_control(error))),
        }
    }

    /// Cancel one of the caller's background tasks through the verified
    /// local cancel path.
    #[tool(
        description = "Cancel one of your detached background dispatch tasks by id through the same identity-verified path as `vyane task cancel`, bounded in time. Returns { confirmed, task } with the task as stored afterwards: confirmed=true when it is now cancelled or interrupted, false otherwise (for example it had already finished, or the cancel path refused to signal). Another owner's task is not_found.",
        input_schema = rmcp::handler::server::tool::schema_for_type::<TaskIdArgs>()
    )]
    async fn vyane_task_cancel(&self, arguments: JsonObject) -> Result<CallToolResult, McpError> {
        let id = match task_id(arguments) {
            Ok(id) => id,
            Err(error) => return Ok(error_json(error)),
        };
        let Some(control) = &self.task_control else {
            return Ok(error_json(SafeToolError::task_control(
                TaskControlError::Unavailable,
            )));
        };
        match control.cancel(id).await {
            Ok(view) => Ok(success_json(&view)),
            Err(error) => Ok(error_json(SafeToolError::task_control(error))),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl rmcp::ServerHandler for VyaneMcpServer {
    fn get_info(&self) -> ServerInfo {
        // `initialize` is the legacy lifecycle. rmcp 3.3 still treats
        // `ProtocolVersion::LATEST` as 2025-11-25; name that revision
        // explicitly so a later LATEST bump cannot make initialize
        // advertise 2026-07-28.
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
            .with_server_info(Implementation::new("vyane", env!("CARGO_PKG_VERSION")))
            .with_instructions(self.instructions())
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2026_07_28))
    }
}

/// Run the MCP server over stdio. Blocks until the client disconnects or the
/// transport errors. Intended as the body of the `vyane mcp` subcommand.
pub async fn run_stdio(service: VyaneService) -> Result<()> {
    let server = VyaneMcpServer::new(service);
    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}

/// Run stdio MCP with an injected workflow control plane. Authentication and
/// daemon discovery remain the embedding process's responsibility.
pub async fn run_stdio_with_workflow_control(
    service: VyaneService,
    workflow_control: Arc<dyn WorkflowControl>,
) -> Result<()> {
    let server = VyaneMcpServer::with_workflow_control(service, workflow_control);
    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}

impl VyaneMcpServer {
    fn instructions(&self) -> String {
        let base = if self.workflow_control.is_some() {
            WORKFLOW_SERVER_INSTRUCTIONS
        } else {
            BASE_SERVER_INSTRUCTIONS
        };
        if self.task_control.is_some() {
            format!("{base}{TASK_TOOL_INSTRUCTIONS}")
        } else {
            base.to_owned()
        }
    }
}

/// Run an already-configured server over stdio, for an embedding process that
/// enables optional ports such as [`VyaneMcpServer::with_task_control`].
pub async fn run_stdio_server(server: VyaneMcpServer) -> Result<()> {
    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}

// ---- helpers ----------------------------------------------------------------

/// Deserialize raw MCP arguments inside the handler so `serde` diagnostics can
/// never cross the protocol boundary. Some diagnostics include the rejected
/// string value, which may itself be a path or secret supplied by a caller.
fn parse_arguments<T>(arguments: JsonObject) -> std::result::Result<T, SafeToolError>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_value(serde_json::Value::Object(arguments))
        .map_err(|_| SafeToolError::invalid_argument("arguments do not match the tool schema"))
}

fn task_id(arguments: JsonObject) -> std::result::Result<String, SafeToolError> {
    let args: TaskIdArgs = parse_arguments(arguments)?;
    if !task_control::is_canonical_task_id(&args.id) {
        return Err(SafeToolError::invalid_argument(
            "id must be a canonical lowercase UUID",
        ));
    }
    Ok(args.id)
}

/// Parse an optional effort token with [`Effort`]'s `FromStr`. The rejected
/// value is never echoed.
fn parse_effort(raw: Option<&str>) -> std::result::Result<Option<Effort>, SafeToolError> {
    raw.map(|value| {
        value.parse::<Effort>().map_err(|_| {
            SafeToolError::invalid_argument("effort must be one of low, medium, high, xhigh, max")
        })
    })
    .transpose()
}

fn workflow_caller_id(arguments: JsonObject) -> std::result::Result<WorkflowRunId, SafeToolError> {
    let args: WorkflowIdArgs = parse_arguments(arguments)?;
    WorkflowRunId::from_str(&args.caller_id).map_err(|_| {
        SafeToolError::invalid_argument("caller_id must be a canonical lowercase UUIDv7")
    })
}

fn workflow_submit_request(
    args: WorkflowSubmitArgs,
) -> std::result::Result<WorkflowSubmitRequest, SafeToolError> {
    let caller_id = WorkflowRunId::from_str(&args.caller_id).map_err(|_| {
        SafeToolError::invalid_argument("caller_id must be a canonical lowercase UUIDv7")
    })?;
    let bundle = workflow_source_bundle(args.workflow_toml, args.prompt_files)?;
    validate_workflow_vars(&args.vars)?;
    Ok(WorkflowSubmitRequest {
        caller_id,
        bundle,
        vars: args.vars,
    })
}

fn workflow_source_bundle(
    workflow_toml: String,
    sources: Vec<WorkflowPromptSourceArgs>,
) -> std::result::Result<WorkflowSourceBundle, SafeToolError> {
    if workflow_toml.is_empty() || workflow_toml.len() > MAX_WORKFLOW_TOML_BYTES {
        return Err(SafeToolError::invalid_argument(
            "workflow_toml exceeds the workflow safety limit",
        ));
    }
    if sources.len() > MAX_WORKFLOW_SOURCES {
        return Err(SafeToolError::invalid_argument(
            "prompt_files exceed the workflow safety limit",
        ));
    }

    let mut source_bytes = workflow_toml.len();
    let mut prompt_files = Vec::with_capacity(sources.len());
    for source in sources {
        if source.path.is_empty()
            || source.path.len() > MAX_WORKFLOW_SOURCE_PATH_BYTES
            || source.content.len() > MAX_WORKFLOW_PROMPT_BYTES
        {
            return Err(SafeToolError::invalid_argument(
                "prompt_files exceed the workflow safety limit",
            ));
        }
        source_bytes = source_bytes
            .checked_add(source.path.len())
            .and_then(|total| total.checked_add(source.content.len()))
            .ok_or_else(|| {
                SafeToolError::invalid_argument("workflow sources exceed the workflow safety limit")
            })?;
        if source_bytes > MAX_WORKFLOW_SOURCE_BYTES {
            return Err(SafeToolError::invalid_argument(
                "workflow sources exceed the workflow safety limit",
            ));
        }
        let path = source.path.parse().map_err(|_| {
            SafeToolError::invalid_argument("prompt source path must be canonical and relative")
        })?;
        prompt_files.push(WorkflowSourceEntry {
            path,
            content: source.content,
        });
    }

    Ok(WorkflowSourceBundle {
        workflow_toml,
        prompt_files,
    })
}

fn validate_workflow_vars(
    vars: &BTreeMap<String, String>,
) -> std::result::Result<(), SafeToolError> {
    if vars.len() > MAX_WORKFLOW_VARS {
        return Err(SafeToolError::invalid_argument(
            "vars exceed the workflow safety limit",
        ));
    }
    let mut total = 0usize;
    for (key, value) in vars {
        if key.is_empty()
            || key.len() > MAX_WORKFLOW_VAR_KEY_BYTES
            || key.contains('\0')
            || value.len() > MAX_WORKFLOW_VAR_VALUE_BYTES
            || value.contains('\0')
        {
            return Err(SafeToolError::invalid_argument(
                "vars exceed the workflow safety limit",
            ));
        }
        total = total
            .checked_add(key.len())
            .and_then(|size| size.checked_add(value.len()))
            .ok_or_else(|| {
                SafeToolError::invalid_argument("vars exceed the workflow safety limit")
            })?;
        if total > MAX_WORKFLOW_VARS_BYTES {
            return Err(SafeToolError::invalid_argument(
                "vars exceed the workflow safety limit",
            ));
        }
    }
    Ok(())
}

/// Parse the MCP sandbox spelling without silently weakening caller intent.
///
/// Omission means read-only. Both public read-only spellings are accepted;
/// every other value is rejected before the service is invoked.
pub fn parse_sandbox(s: Option<&str>) -> Result<vyane_core::Sandbox, &'static str> {
    use vyane_core::Sandbox;
    match s {
        None | Some("read_only" | "read-only") => Ok(Sandbox::ReadOnly),
        Some("write") => Ok(Sandbox::Write),
        Some("full") => Ok(Sandbox::Full),
        Some(_) => Err("sandbox must be one of read_only, read-only, write, or full"),
    }
}

fn parse_optional_sandbox(s: Option<&str>) -> Result<Option<vyane_core::Sandbox>, &'static str> {
    match s {
        None => Ok(None),
        Some(raw) => parse_sandbox(Some(raw)).map(Some),
    }
}

fn resolve_mcp_dispatch_target(args: &DispatchArgs) -> String {
    if let Some(profile) = args.profile.as_deref() {
        format!("profile:{}", profile.trim())
    } else {
        args.target.clone().unwrap_or_default()
    }
}

/// Parse an explicit history status. Unknown values are rejected rather than
/// being widened into an unfiltered query.
/// Uses the shared service parser, so MCP, REST and the CLI accept the same
/// values and report the same fixed message.
pub fn parse_status(s: &str) -> Result<RunStatus, &'static str> {
    vyane_service::parse_run_status_filter(s).map_err(|_| vyane_service::RUN_STATUS_FILTER_ERROR)
}

fn history_filter(args: HistoryArgs) -> std::result::Result<HistoryFilter, SafeToolError> {
    if args
        .since
        .zip(args.until)
        .is_some_and(|(since, until)| since > until)
    {
        return Err(SafeToolError::invalid_argument(
            "since must not be later than until",
        ));
    }
    if !(1..=MAX_HISTORY_LIMIT).contains(&args.limit) {
        return Err(SafeToolError::invalid_argument(
            "limit must be between 1 and 1000",
        ));
    }
    let status = match args.status.as_deref() {
        None => None,
        Some(status) => Some(parse_status(status).map_err(SafeToolError::invalid_argument)?),
    };
    Ok(HistoryFilter {
        limit: (!args.stats).then_some(args.limit),
        status,
        provider: args.provider,
        since: args.since,
        until: args.until,
    })
}

fn execution_input_limit() -> SafeToolError {
    SafeToolError::invalid_argument("execution input exceeds the safety limit")
}

fn validate_execution_text(
    value: &str,
    max_bytes: usize,
) -> std::result::Result<(), SafeToolError> {
    if value.len() > max_bytes {
        Err(execution_input_limit())
    } else {
        Ok(())
    }
}

fn validate_optional_execution_text(
    value: Option<&str>,
    max_bytes: usize,
) -> std::result::Result<(), SafeToolError> {
    value.map_or(Ok(()), |value| validate_execution_text(value, max_bytes))
}

fn validate_execution_list(
    values: &[String],
    max_items: usize,
    max_bytes: usize,
) -> std::result::Result<(), SafeToolError> {
    if values.len() > max_items || values.iter().any(|value| value.len() > max_bytes) {
        Err(execution_input_limit())
    } else {
        Ok(())
    }
}

/// Reject dispatch strings that exceed the workflow plan budget of the field
/// they stand in for. Closed values such as sandbox are checked separately.
fn validate_dispatch_inputs(args: &DispatchArgs) -> std::result::Result<(), SafeToolError> {
    validate_execution_text(&args.task, MAX_EXECUTION_TASK_BYTES)?;
    validate_optional_execution_text(args.target.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    validate_optional_execution_text(args.profile.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    validate_optional_execution_text(args.harness.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    validate_optional_execution_text(args.model.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    if args.target.is_some() && args.profile.is_some() {
        return Err(SafeToolError::invalid_argument(
            "pass either target or profile, not both",
        ));
    }
    let has_target = args.target.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_profile = args
        .profile
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if args.profile.as_deref().is_some_and(|s| s.trim().is_empty()) {
        return Err(SafeToolError::invalid_argument("profile must not be empty"));
    }
    if args.target.as_deref().is_some_and(|s| s.trim().is_empty()) {
        return Err(SafeToolError::invalid_argument("target must not be empty"));
    }
    if !has_target && !has_profile {
        return Err(SafeToolError::invalid_argument(
            "dispatch requires target or profile",
        ));
    }
    validate_optional_execution_text(args.workdir.as_deref(), MAX_EXECUTION_WORKDIR_BYTES)?;
    validate_optional_execution_text(args.system.as_deref(), MAX_EXECUTION_SYSTEM_BYTES)?;
    validate_optional_execution_text(args.route_stage.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    validate_optional_execution_text(args.route_tier.as_deref(), MAX_EXECUTION_TARGET_BYTES)?;
    validate_execution_list(
        &args.route_tags,
        MAX_EXECUTION_ROUTE_VALUES,
        MAX_EXECUTION_TARGET_BYTES,
    )?;
    validate_execution_list(
        &args.route_candidates,
        MAX_EXECUTION_ROUTE_VALUES,
        MAX_EXECUTION_TARGET_BYTES,
    )?;
    validate_optional_execution_text(args.session.as_deref(), MAX_EXECUTION_SESSION_BYTES)?;
    validate_execution_list(
        &args.labels,
        MAX_EXECUTION_LABELS,
        MAX_EXECUTION_LABEL_BYTES,
    )?;
    // The merged label set (caller labels plus routing hints) goes through
    // the same parser CLI and REST use. Its errors are position-only, but
    // the MCP result keeps a fixed message anyway.
    vyane_service::parse_labels(dispatch_labels(args)).map_err(|_| {
        SafeToolError::invalid_argument(
            "labels must be key=value pairs with a canonical key and a single-line value",
        )
    })?;
    Ok(())
}

fn validate_broadcast_inputs(args: &BroadcastArgs) -> std::result::Result<(), SafeToolError> {
    validate_execution_text(&args.task, MAX_EXECUTION_TASK_BYTES)?;
    validate_broadcast_targets(&args.targets)?;
    validate_optional_execution_text(args.workdir.as_deref(), MAX_EXECUTION_WORKDIR_BYTES)?;
    validate_optional_execution_text(args.system.as_deref(), MAX_EXECUTION_SYSTEM_BYTES)?;
    Ok(())
}

const MAX_ROUNDTABLE_TARGET_SPEC_BYTES: usize = 512;

fn roundtable_request(
    args: RoundtableArgs,
) -> std::result::Result<RoundtableRequest, SafeToolError> {
    let topic = args.task.trim();
    if topic.is_empty() {
        return Err(SafeToolError::invalid_argument("roundtable task is empty"));
    }
    if topic.len() > MAX_ROUNDTABLE_TOPIC_BYTES {
        return Err(SafeToolError::invalid_argument(
            "roundtable task is too long or not allowed",
        ));
    }
    let count = args.targets.len();
    if count < 2 {
        return Err(SafeToolError::invalid_argument(
            "roundtable requires at least 2 targets",
        ));
    }
    if count > MAX_SERVICE_ROUNDTABLE_PARTICIPANTS {
        return Err(SafeToolError::invalid_argument(
            "roundtable allows at most 8 targets",
        ));
    }
    let max_rounds = args.max_rounds.unwrap_or(1);
    if max_rounds == 0 || max_rounds > MAX_SERVICE_ROUNDTABLE_ROUNDS {
        return Err(SafeToolError::invalid_argument(
            "max_rounds must be from 1 through 8",
        ));
    }
    if let Some(threshold) = args.converge_threshold {
        let threshold_len = usize::try_from(threshold).unwrap_or(usize::MAX);
        if threshold == 0 || threshold_len > count {
            return Err(SafeToolError::invalid_argument(
                "converge_threshold must be from 1 through the target count",
            ));
        }
    }
    let mut participants = Vec::with_capacity(count);
    let mut ids = Vec::with_capacity(count);
    for spec in &args.targets {
        let participant = parse_roundtable_target(spec)?;
        if ids.iter().any(|id| id == &participant.id) {
            return Err(SafeToolError::invalid_argument(
                "roundtable target is empty or not allowed",
            ));
        }
        ids.push(participant.id.clone());
        participants.push(participant);
    }
    Ok(RoundtableRequest {
        topic: topic.to_owned(),
        participants,
        max_rounds,
        quorum: args
            .converge_threshold
            .map(|value| usize::try_from(value).unwrap_or(usize::MAX)),
        opinion_byte_limit: None,
    })
}

fn parse_roundtable_target(
    spec: &str,
) -> std::result::Result<RoundtableParticipant, SafeToolError> {
    let rejected = SafeToolError::invalid_argument("roundtable target is empty or not allowed");
    let spec = spec.trim();
    if spec.is_empty()
        || spec.len() > MAX_ROUNDTABLE_TARGET_SPEC_BYTES
        || spec.contains('\\')
        || spec.contains(':')
        || spec.chars().any(|ch| ch.is_ascii_control())
    {
        return Err(rejected);
    }
    let Some((id, rest)) = spec.split_once('=') else {
        return Err(rejected);
    };
    if roundtable_part_rejected(id) || id.contains('/') || id.contains('@') || id.contains('=') {
        return Err(rejected);
    }
    let (target, role) = match rest.split_once('@') {
        Some((target, role)) => (target, role),
        None => (rest, "participant"),
    };
    if roundtable_part_rejected(role)
        || role.contains('/')
        || role.contains('@')
        || role.contains('=')
    {
        return Err(rejected);
    }
    let Some((provider, model)) = target.split_once('/') else {
        return Err(rejected);
    };
    if roundtable_part_rejected(provider)
        || roundtable_part_rejected(model)
        || provider.contains('/')
        || model.contains('/')
        || provider.contains('=')
        || model.contains('=')
        || provider.contains('@')
        || model.contains('@')
    {
        return Err(rejected);
    }
    Ok(RoundtableParticipant {
        id: id.to_owned(),
        provider: provider.to_owned(),
        model: model.to_owned(),
        role: role.to_owned(),
    })
}

fn roundtable_part_rejected(part: &str) -> bool {
    part.is_empty()
        || part == "."
        || part == ".."
        || part.starts_with('.')
        || part
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_ascii_control())
}

fn roundtable_public_error(error: RoundtableError) -> SafeToolError {
    match error {
        RoundtableError::Request(error) => roundtable_request_error(error),
        RoundtableError::Run(error) => roundtable_run_error(error),
    }
}

fn roundtable_request_error(error: RoundtableRequestError) -> SafeToolError {
    let message = match error {
        RoundtableRequestError::EmptyTopic => "roundtable task is empty",
        RoundtableRequestError::TopicNotAllowed => "roundtable task is too long or not allowed",
        RoundtableRequestError::TooFewParticipants => "roundtable requires at least 2 targets",
        RoundtableRequestError::TooManyParticipants => "roundtable allows at most 8 targets",
        RoundtableRequestError::InvalidMaxRounds => "max_rounds must be from 1 through 8",
        RoundtableRequestError::InvalidQuorum => {
            "converge_threshold must be from 1 through the target count"
        }
        RoundtableRequestError::InvalidParticipant
        | RoundtableRequestError::DuplicateParticipant
        | RoundtableRequestError::InvalidTarget
        | RoundtableRequestError::InvalidRole => "roundtable target is empty or not allowed",
        RoundtableRequestError::InvalidOpinionLimit | RoundtableRequestError::InvalidTimeout => {
            "roundtable request is invalid"
        }
    };
    SafeToolError::invalid_argument(message)
}

fn roundtable_run_error(error: RoundtableRunError) -> SafeToolError {
    match error {
        RoundtableRunError::Cancelled => SafeToolError::from_kind(ErrorKind::Cancelled),
        RoundtableRunError::StateRejected { .. } | RoundtableRunError::SnapshotFailed => {
            SafeToolError::from_kind(ErrorKind::Other)
        }
    }
}

fn roundtable_success_json(outcome: &RoundtableOutcome) -> CallToolResult {
    let snapshot = serde_json::from_str(&outcome.snapshot_json).ok();
    let payload = RoundtableToolOutput {
        operation_status: "completed",
        consensus_state: outcome.consensus_state,
        rounds: outcome.transcript.len(),
        participants: &outcome.participants,
        transcript: &outcome.transcript,
        snapshot,
        detail_omitted: false,
    };
    let receipt = RoundtableReceipt {
        operation_status: "completed",
        consensus_state: outcome.consensus_state,
        rounds: outcome.transcript.len(),
        participant_count: outcome.participants.len(),
        detail_omitted: true,
    };
    execution_success_json(&payload, &receipt)
}

const DECOMPOSE_SCHEMA: &str = "vyane-decompose.v1";

/// Task used in the merge prompt when a plan is supplied without a task.
const SUPPLIED_PLAN_TASK: &str = "Combine the results of the supplied decomposition plan.";

enum DecomposeChecked {
    Preview(DecomposePreviewOutput),
    Run {
        request: Box<DecomposeRequest>,
        source: DecomposePlanSource,
    },
}

/// Check every argument and a supplied plan. Nothing here calls the service.
fn decompose_check(args: DecomposeArgs) -> std::result::Result<DecomposeChecked, SafeToolError> {
    let max_subtasks = decompose_bound(
        args.max_subtasks,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        "max_subtasks must be from 1 through 16",
    )?;
    let max_layers = decompose_bound(
        args.max_layers,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        "max_layers must be from 1 through 8",
    )?;
    let max_concurrency = decompose_bound(
        args.max_concurrency,
        DEFAULT_DECOMPOSE_CONCURRENCY,
        MAX_DECOMPOSE_CONCURRENCY,
        "max_concurrency must be from 1 through 8",
    )?;
    let limits = DecompositionLimits::default()
        .with_max_subtasks(max_subtasks)
        .with_max_layers(max_layers);
    let target = decompose_target(args.target)?;
    let planner = decompose_target(args.planner)?;
    let synthesizer = decompose_target(args.synthesizer)?;
    if let Some(task) = &args.task {
        if task.trim().is_empty() {
            return Err(decompose_request_error(DecomposeRequestError::EmptyTask));
        }
        if task.len() > MAX_DECOMPOSE_TASK_BYTES {
            return Err(decompose_request_error(DecomposeRequestError::TaskTooLong));
        }
    }
    let plan = args.plan.map(decomposition_plan);
    let layers = plan
        .as_ref()
        .map(|plan| decompose_layers(plan, &limits))
        .transpose()?;

    if args.dry_run {
        let Some(layers) = layers else {
            return Err(SafeToolError::invalid_argument("dry_run requires a plan"));
        };
        return Ok(DecomposeChecked::Preview(decompose_preview(layers)));
    }

    let Some(worker) = target else {
        return Err(SafeToolError::invalid_argument(
            "decompose requires a target unless dry_run is true",
        ));
    };
    let (request, source) = match plan {
        Some(plan) => {
            let task = args.task.unwrap_or_else(|| SUPPLIED_PLAN_TASK.to_owned());
            (
                DecomposeRequest::with_plan(task, plan, worker),
                DecomposePlanSource::Provided,
            )
        }
        None => {
            let Some(task) = args.task else {
                return Err(SafeToolError::invalid_argument(
                    "decompose requires a task unless a plan is supplied",
                ));
            };
            let planner = planner.unwrap_or_else(|| worker.clone());
            (
                DecomposeRequest::with_planner(task, planner, worker)
                    .with_planner_max_subtasks(max_subtasks),
                DecomposePlanSource::Planner,
            )
        }
    };
    let mut request = request
        .with_limits(limits)
        .with_max_concurrency(max_concurrency)
        .with_dependency_context(args.dependency_context.unwrap_or(true));
    if let Some(synthesizer) = synthesizer {
        request = request.with_synthesizer(synthesizer);
    }
    Ok(DecomposeChecked::Run {
        request: Box::new(request),
        source,
    })
}

/// `None` means `default`. Zero and values above `max` are rejected.
fn decompose_bound(
    value: Option<usize>,
    default: usize,
    max: usize,
    message: &'static str,
) -> std::result::Result<usize, SafeToolError> {
    match value {
        None => Ok(default),
        Some(value) if (1..=max).contains(&value) => Ok(value),
        Some(_) => Err(SafeToolError::invalid_argument(message)),
    }
}

fn decompose_target(
    selector: Option<String>,
) -> std::result::Result<Option<DecomposeTarget>, SafeToolError> {
    selector
        .map(|selector| DecomposeTarget::new(selector).map_err(decompose_request_error))
        .transpose()
}

fn decomposition_plan(args: DecomposePlanArgs) -> DecompositionPlan {
    DecompositionPlan {
        should_decompose: true,
        subtasks: args
            .subtasks
            .into_iter()
            .map(|subtask| {
                let mut converted = Subtask::new(subtask.name, subtask.task);
                if let Some(provider) = subtask.provider {
                    converted.provider = provider;
                }
                converted.depends_on = subtask.depends_on;
                converted
            })
            .collect(),
        raw_response: String::new(),
    }
}

/// Strict validation with in-layer name order, matching the runner.
fn decompose_layers(
    plan: &DecompositionPlan,
    limits: &DecompositionLimits,
) -> std::result::Result<Vec<Vec<Subtask>>, SafeToolError> {
    let layers = plan
        .validate_with_limits(limits)
        .map_err(|error| decompose_invalid_plan(error.as_str()))?;
    Ok(layers
        .into_iter()
        .map(|mut layer| {
            layer.sort_by(|left, right| left.name.cmp(&right.name));
            layer
        })
        .collect())
}

fn decompose_preview(layers: Vec<Vec<Subtask>>) -> DecomposePreviewOutput {
    let layer_count = layers.len();
    let names = layers
        .iter()
        .map(|layer| layer.iter().map(|subtask| subtask.name.clone()).collect())
        .collect();
    let subtasks: Vec<DecomposePreviewEntry> = layers
        .into_iter()
        .enumerate()
        .flat_map(|(index, layer)| {
            layer.into_iter().map(move |subtask| {
                let mut depends_on = subtask.depends_on;
                depends_on.sort();
                depends_on.dedup();
                DecomposePreviewEntry {
                    name: subtask.name,
                    layer: index,
                    provider: subtask.provider,
                    depends_on,
                }
            })
        })
        .collect();
    DecomposePreviewOutput {
        schema: DECOMPOSE_SCHEMA,
        mode: "dry_run",
        status: "valid",
        plan_source: DecomposePlanSource::Provided,
        subtask_count: subtasks.len(),
        layer_count,
        layers: names,
        subtasks,
    }
}

/// Static message per validation category. The rejected plan is never quoted.
fn decompose_invalid_plan(code: &str) -> SafeToolError {
    let message = match code {
        "empty_plan" => "decomposition plan is invalid (empty_plan)",
        "too_many_subtasks" => "decomposition plan is invalid (too_many_subtasks)",
        "too_many_layers" => "decomposition plan is invalid (too_many_layers)",
        "empty_subtask_name" => "decomposition plan is invalid (empty_subtask_name)",
        "subtask_name_too_long" => "decomposition plan is invalid (subtask_name_too_long)",
        "subtask_name_control_char" => "decomposition plan is invalid (subtask_name_control_char)",
        "duplicate_subtask_name" => "decomposition plan is invalid (duplicate_subtask_name)",
        "empty_subtask_task" => "decomposition plan is invalid (empty_subtask_task)",
        "subtask_task_too_long" => "decomposition plan is invalid (subtask_task_too_long)",
        "self_dependency" => "decomposition plan is invalid (self_dependency)",
        "too_many_dependencies" => "decomposition plan is invalid (too_many_dependencies)",
        "unknown_dependency" => "decomposition plan is invalid (unknown_dependency)",
        "cyclic_dependency" => "decomposition plan is invalid (cyclic_dependency)",
        _ => "decomposition plan is invalid",
    };
    SafeToolError::invalid_argument(message)
}

fn decompose_request_error(error: DecomposeRequestError) -> SafeToolError {
    let message = match error {
        DecomposeRequestError::EmptyTask => "decomposition task is empty",
        DecomposeRequestError::TaskTooLong => "decomposition task is too long",
        DecomposeRequestError::InvalidTarget => "decomposition target is empty or not allowed",
        DecomposeRequestError::InvalidConcurrency => "max_concurrency must be from 1 through 8",
        DecomposeRequestError::InvalidMaxSubtasks => "max_subtasks must be from 1 through 16",
        _ => "decomposition request is invalid",
    };
    SafeToolError::invalid_argument(message)
}

fn decompose_public_error(error: DecomposeError, source: DecomposePlanSource) -> SafeToolError {
    match error {
        DecomposeError::Request(error) => decompose_request_error(error),
        DecomposeError::InvalidPlan { code } => match source {
            DecomposePlanSource::Provided => decompose_invalid_plan(code),
            _ => SafeToolError {
                code: PublicErrorCode::Internal,
                message: "decomposition planner returned an invalid plan",
            },
        },
        DecomposeError::Planner(DecomposeStepFault::Cancelled) | DecomposeError::Cancelled => {
            SafeToolError::from_kind(ErrorKind::Cancelled)
        }
        DecomposeError::Planner(_) => SafeToolError {
            code: PublicErrorCode::Internal,
            message: "decomposition planner failed",
        },
        _ => SafeToolError::from_kind(ErrorKind::Other),
    }
}

fn decompose_success_json(report: &DecomposeReport) -> CallToolResult {
    let payload = DecomposeToolOutput {
        schema: DECOMPOSE_SCHEMA,
        mode: "run",
        operation_status: "completed",
        status: report.status,
        plan_source: report.plan_source,
        layer_count: report.layers.len(),
        completed_layers: report.completed_layers,
        layers: &report.layers,
        subtasks: &report.subtasks,
        synthesis_fault: report.synthesis_fault,
        merged_output: report.merged_output.as_deref(),
        detail_omitted: false,
    };
    let receipt = DecomposeReceipt {
        schema: DECOMPOSE_SCHEMA,
        mode: "run",
        operation_status: "completed",
        status: report.status,
        plan_source: report.plan_source,
        layer_count: report.layers.len(),
        completed_layers: report.completed_layers,
        subtask_count: report.subtasks.len(),
        failed_subtask_count: report
            .subtasks
            .iter()
            .filter(|outcome| matches!(outcome.status, SubtaskStatus::Failed(_)))
            .count(),
        synthesis_fault: report.synthesis_fault,
        detail_omitted: true,
    };
    execution_success_json(&payload, &receipt)
}

const COLLABORATE_SCHEMA: &str = "vyane-collaborate.v1";

/// Largest accepted `provider/model` participant selector, in bytes.
const MAX_COLLABORATE_PARTICIPANT_BYTES: usize = 256;

/// Argument-only shape of a `vyane_collaborate` call. Built before
/// configuration is consulted.
struct CollaborateShape {
    task: String,
    pattern: CollaborationPattern,
    limits: CollaborationLimits,
    round_context: bool,
    participants: Vec<(String, String)>,
}

/// Check every argument-only rule. Nothing here reads configuration,
/// opens storage, or calls a model.
fn collaborate_check(
    args: CollaborateArgs,
) -> std::result::Result<CollaborateShape, SafeToolError> {
    if args.task.trim().is_empty() {
        return Err(collaborate_run_error(CollaborationRunError::EmptyTask));
    }
    if args.task.len() > MAX_COLLABORATION_TASK_BYTES {
        return Err(collaborate_run_error(CollaborationRunError::TaskTooLong));
    }
    let pattern = match args.pattern.as_deref() {
        None | Some("review") => CollaborationPattern::Review,
        Some("consensus") => CollaborationPattern::Consensus,
        Some("debate") => CollaborationPattern::Debate,
        Some(_) => {
            return Err(SafeToolError::invalid_argument(
                "pattern must be review, consensus, or debate",
            ));
        }
    };
    let limits = CollaborationLimits {
        max_rounds: args.max_rounds.unwrap_or(DEFAULT_COLLABORATION_MAX_ROUNDS),
        max_participants: COLLABORATION_MAX_PARTICIPANTS_CAP,
    };
    if limits.validate().is_err() {
        return Err(SafeToolError::invalid_argument(
            "max_rounds must be from 1 through 16",
        ));
    }
    if args.participants.len() > COLLABORATION_MAX_PARTICIPANTS_CAP {
        return Err(collaborate_run_error(
            CollaborationRunError::InvalidParticipants {
                code: "too_many_participants",
            },
        ));
    }
    let mut participants: Vec<(String, String)> = Vec::with_capacity(args.participants.len());
    for selector in &args.participants {
        let (provider, model) = collaborate_participant(selector).ok_or(
            SafeToolError::invalid_argument("collaboration participant must be provider/model"),
        )?;
        if participants
            .iter()
            .any(|(seen_provider, seen_model)| seen_provider == provider && seen_model == model)
        {
            return Err(collaborate_run_error(
                CollaborationRunError::InvalidParticipants {
                    code: "duplicate_participant",
                },
            ));
        }
        participants.push((provider.to_owned(), model.to_owned()));
    }
    if participants.len() < pattern.min_participants() {
        return Err(collaborate_run_error(
            CollaborationRunError::InvalidParticipants {
                code: "too_few_participants",
            },
        ));
    }
    Ok(CollaborateShape {
        task: args.task,
        pattern,
        limits,
        round_context: args.round_context.unwrap_or(true),
        participants,
    })
}

/// Accept only `provider/model`. Profile names, `auto`, prefixed selectors,
/// whitespace, control characters, and backslashes are rejected: a
/// participant must name the exact direct target the executor will dispatch.
fn collaborate_participant(selector: &str) -> Option<(&str, &str)> {
    if selector.len() > MAX_COLLABORATE_PARTICIPANT_BYTES
        || selector.contains('\\')
        || selector
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let (provider, model) = selector.split_once('/')?;
    let valid = |part: &str| !part.is_empty() && !part.starts_with('.');
    (valid(provider) && !provider.contains(':') && valid(model)).then_some((provider, model))
}

/// Resolve every participant from configuration and build the session in
/// memory. Configuration is read; storage is not opened and no model is
/// called.
fn collaborate_resolve(
    service: &VyaneService,
    shape: CollaborateShape,
) -> std::result::Result<CollaborationRequest, SafeToolError> {
    let mut targets = Vec::with_capacity(shape.participants.len());
    for (provider, model) in &shape.participants {
        targets.push(collaborate_target(service, provider, model).map_err(collaborate_run_error)?);
    }
    // The session is the authority on participants and limits.
    CollaborationSession::new(shape.pattern, targets.clone(), shape.limits)
        .map_err(|error| collaborate_run_error(collaborate_session_error(error)))?;
    Ok(
        CollaborationRequest::new(shape.task, shape.pattern, targets, shape.limits)
            .round_context(shape.round_context),
    )
}

/// Resolve one participant the way the service executor will and require a
/// single direct target with the same provider and model.
fn collaborate_target(
    service: &VyaneService,
    provider: &str,
    model: &str,
) -> std::result::Result<Target, CollaborationRunError> {
    let resolved = match service.resolve(&format!("target:{provider}/{model}")) {
        Ok(resolved) => resolved,
        // Drop the error as a value. Its text can quote configuration details.
        Err(error) => {
            drop(error);
            return Err(CollaborationRunError::Unavailable);
        }
    };
    let [bound] = resolved.chain.as_slice() else {
        return Err(CollaborationRunError::UnsupportedParticipant { code: "identity" });
    };
    let target = &bound.target;
    if target.harness.is_some() {
        return Err(CollaborationRunError::UnsupportedParticipant { code: "harness" });
    }
    if target.provider.as_str() != provider || target.model.as_str() != model {
        return Err(CollaborationRunError::UnsupportedParticipant { code: "identity" });
    }
    Ok(target.clone())
}

fn collaborate_session_error(error: CollaborationError) -> CollaborationRunError {
    match error {
        CollaborationError::InvalidMaxRounds { .. } => CollaborationRunError::InvalidLimits {
            code: "invalid_max_rounds",
        },
        CollaborationError::InvalidMaxParticipants { .. } => CollaborationRunError::InvalidLimits {
            code: "invalid_max_participants",
        },
        CollaborationError::TooFewParticipants { .. } => {
            CollaborationRunError::InvalidParticipants {
                code: "too_few_participants",
            }
        }
        CollaborationError::TooManyParticipants { .. } => {
            CollaborationRunError::InvalidParticipants {
                code: "too_many_participants",
            }
        }
        CollaborationError::DuplicateParticipant { .. } => {
            CollaborationRunError::InvalidParticipants {
                code: "duplicate_participant",
            }
        }
        _ => CollaborationRunError::SessionRejected { code: "invalid" },
    }
}

/// Map a run error to a closed public error. Every message is a compile-time
/// constant; the task, prompts, replies, and provider errors never appear.
fn collaborate_run_error(error: CollaborationRunError) -> SafeToolError {
    let (code, message) = match error {
        CollaborationRunError::EmptyTask => (
            PublicErrorCode::InvalidArgument,
            "collaboration task is empty",
        ),
        CollaborationRunError::TaskTooLong => (
            PublicErrorCode::InvalidArgument,
            "collaboration task is too long",
        ),
        CollaborationRunError::InvalidLimits { .. } => (
            PublicErrorCode::InvalidArgument,
            "max_rounds must be from 1 through 16",
        ),
        CollaborationRunError::InvalidParticipants { code } => (
            PublicErrorCode::InvalidArgument,
            match code {
                "too_few_participants" => {
                    "collaboration participants are invalid (too_few_participants)"
                }
                "too_many_participants" => {
                    "collaboration participants are invalid (too_many_participants)"
                }
                "duplicate_participant" => {
                    "collaboration participants are invalid (duplicate_participant)"
                }
                _ => "collaboration participants are invalid",
            },
        ),
        CollaborationRunError::Unavailable => (
            PublicErrorCode::Unavailable,
            "collaboration participant is not configured or unavailable",
        ),
        CollaborationRunError::UnsupportedParticipant { code } => (
            PublicErrorCode::InvalidArgument,
            match code {
                "harness" => "collaboration participant cannot be dispatched (harness)",
                "protocol" => "collaboration participant cannot be dispatched (protocol)",
                "identity" => "collaboration participant cannot be dispatched (identity)",
                _ => "collaboration participant cannot be dispatched",
            },
        ),
        CollaborationRunError::Cancelled => return SafeToolError::from_kind(ErrorKind::Cancelled),
        CollaborationRunError::UnusableOutput => (
            PublicErrorCode::Internal,
            "collaboration step returned unusable output",
        ),
        _ => (PublicErrorCode::Internal, "collaboration run failed"),
    };
    SafeToolError { code, message }
}

fn collaborate_label(target: &Target) -> String {
    format!("{}/{}", target.provider.as_str(), target.model.as_str())
}

fn collaborate_participants(targets: &[Target]) -> Vec<CollaborateParticipantEntry> {
    targets
        .iter()
        .map(|target| CollaborateParticipantEntry {
            provider: target.provider.as_str().to_owned(),
            model: target.model.as_str().to_owned(),
            protocol: target.protocol.as_str(),
        })
        .collect()
}

fn collaborate_preview(request: &CollaborationRequest) -> CollaboratePreviewOutput {
    CollaboratePreviewOutput {
        schema: COLLABORATE_SCHEMA,
        mode: "dry_run",
        status: "valid",
        pattern: request.pattern,
        max_rounds: request.limits.max_rounds,
        round_context: request.round_context,
        sandbox: "read_only",
        participants: collaborate_participants(&request.participants),
    }
}

fn collaborate_success_json(
    result: &CollaborationResult,
    request: &CollaborationRequest,
) -> CallToolResult {
    let output = |detail: bool| CollaborateToolOutput {
        schema: COLLABORATE_SCHEMA,
        mode: "run",
        operation_status: "completed",
        status: result.status,
        pattern: result.pattern,
        round_context: request.round_context,
        sandbox: "read_only",
        rounds_completed: result.rounds_completed,
        participants: collaborate_participants(&request.participants),
        turns: result
            .outputs
            .iter()
            .map(|turn| CollaborateTurnEntry {
                round: turn.round,
                participant: collaborate_label(&turn.participant),
                outcome: turn.outcome,
                response: detail.then_some(turn.response.as_str()),
            })
            .collect(),
        detail_omitted: !detail,
    };
    execution_success_json(&output(true), &output(false))
}

fn validate_broadcast_targets(raw: &str) -> std::result::Result<(), SafeToolError> {
    if raw.len() > MAX_BROADCAST_TARGETS_BYTES {
        return Err(SafeToolError::invalid_argument(
            "targets exceed the MCP safety limit",
        ));
    }
    let mut count = 0usize;
    for selector in raw.split(',') {
        if selector.len() > MAX_EXECUTION_TARGET_BYTES {
            return Err(SafeToolError::invalid_argument(
                "targets exceed the MCP safety limit",
            ));
        }
        if selector.trim().is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_BROADCAST_TARGETS {
            return Err(SafeToolError::invalid_argument(
                "targets must contain between 1 and 64 selectors",
            ));
        }
    }
    if count == 0 {
        return Err(SafeToolError::invalid_argument(
            "targets must contain between 1 and 64 selectors",
        ));
    }
    Ok(())
}

fn dispatch_labels(args: &DispatchArgs) -> Vec<String> {
    let mut labels = args.labels.clone();
    if let Some(stage) = &args.route_stage {
        upsert_label(&mut labels, "routing.stage", stage);
    }
    if let Some(tier) = &args.route_tier {
        upsert_label(&mut labels, "routing.tier", tier);
    }
    if !args.route_tags.is_empty() {
        upsert_label(&mut labels, "routing.tags", &args.route_tags.join(","));
    }
    if !args.route_candidates.is_empty() {
        upsert_label(
            &mut labels,
            "routing.candidates",
            &args.route_candidates.join(","),
        );
    }
    if let Some(allow) = args.allow_frontier {
        upsert_label(
            &mut labels,
            "routing.allow_frontier",
            if allow { "true" } else { "false" },
        );
    }
    labels
}

fn upsert_label(labels: &mut Vec<String>, key: &str, value: &str) {
    labels.retain(|label| label.split_once('=').map(|(seen, _)| seen) != Some(key));
    labels.push(format!("{key}={value}"));
}

/// Serialize a value as a single JSON-text content block in a successful tool
/// result. Serialization itself cannot fail for our value types (all serde
/// derived); the `expect` matches that contract and surfaces a bug if it ever
/// does not hold.
fn success_json<T: Serialize + ?Sized>(value: &T) -> CallToolResult {
    match serialize_json_bounded(value, MAX_TOOL_OUTPUT_BYTES) {
        Some(text) => success_text(text),
        None => error_json(SafeToolError::output_limit()),
    }
}

/// Serialize a workflow lifecycle view. If the full view (including a large
/// success answer) cannot fit the tool budget, drop the answer body and set
/// `output_omitted` rather than failing a successful run as a tool error.
fn workflow_view_success_json(view: &WorkflowView) -> CallToolResult {
    if let Some(text) = serialize_json_bounded(view, MAX_TOOL_OUTPUT_BYTES) {
        return success_text(text);
    }
    let mut reduced = view.clone();
    if reduced.output.is_some() || reduced.state == WorkflowState::Succeeded {
        reduced.output = None;
        reduced.output_omitted = reduced.state == WorkflowState::Succeeded;
    }
    match serialize_json_bounded(&reduced, MAX_TOOL_OUTPUT_BYTES) {
        Some(text) => success_text(text),
        None => error_json(SafeToolError::output_limit()),
    }
}

/// Serialize one diagnostics result under a hard byte budget. The bounded
/// error envelope is intentionally outside this success-payload budget so an
/// overflow can always be reported.
fn diagnostic_success_json<T: Serialize + ?Sized>(value: &T) -> CallToolResult {
    match serialize_json_bounded(value, DIAGNOSTIC_MAX_OUTPUT_BYTES) {
        Some(text) => success_text(text),
        None => error_json(SafeToolError::diagnostic_limit()),
    }
}

/// Carry a safe error envelope in a successful MCP result. This function has no
/// source-error parameter by design, making accidental formatting impossible.
fn error_json(error: SafeToolError) -> CallToolResult {
    let text = serialize_json_bounded(
        &ToolErrorEnvelope {
            status: "error",
            error,
        },
        MAX_TOOL_OUTPUT_BYTES,
    )
    .expect("safe tool error is bounded by construction");
    success_text(text)
}

fn execution_success_json<T: Serialize + ?Sized, R: Serialize + ?Sized>(
    payload: &T,
    receipt: &R,
) -> CallToolResult {
    if let Some(text) = serialize_json_bounded(payload, MAX_TOOL_OUTPUT_BYTES) {
        return success_text(text);
    }
    let text = serialize_json_bounded(receipt, MAX_TOOL_OUTPUT_BYTES)
        .expect("bounded execution receipt fits the tool result budget");
    success_text(text)
}

fn success_text(text: String) -> CallToolResult {
    CallToolResult::success(vec![Content::text(text)])
}

/// Serialize directly into a capped buffer. Returning `None` discards the
/// partial prefix, so an oversized model response is neither duplicated into
/// an unbounded JSON string nor reflected in the limit error.
fn serialize_json_bounded<T: Serialize + ?Sized>(value: &T, limit: usize) -> Option<String> {
    let mut writer = BoundedJsonWriter::new(limit);
    match serde_json::to_writer_pretty(&mut writer, value) {
        Ok(()) => Some(
            String::from_utf8(writer.bytes).expect("serde_json writes UTF-8 bytes by construction"),
        ),
        Err(_) if writer.exceeded => None,
        Err(error) => panic!("tool result payload is JSON-serializable by construction: {error}"),
    }
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedJsonWriter {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(limit.min(8 * 1024)),
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedJsonWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if buffer.len() > self.limit.saturating_sub(self.bytes.len()) {
            self.exceeded = true;
            return Err(std::io::Error::other("bounded JSON output exceeded"));
        }
        self.bytes.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Classify by typed domain kind while discarding every source message and
/// context frame. An untyped `anyhow` chain is always the generic internal
/// category.
fn classify_service_error(error: &anyhow::Error) -> SafeToolError {
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<UnsupportedRequestEffort>().is_some())
    {
        return SafeToolError::unsupported_effort();
    }
    if let Some(error) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DiagnosticError>())
    {
        return SafeToolError::from_diagnostic_kind(error.kind);
    }
    let kind = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<VyaneError>())
        .map(|error| error.kind);
    kind.map_or_else(
        || SafeToolError::from_kind(ErrorKind::Other),
        SafeToolError::from_kind,
    )
}

/// Map a feedback/outcome service error to a closed public error. A missing
/// and a foreign run share one `not_found` result; a caller-input error uses
/// `on_config`; anything else is an internal failure without detail.
fn classify_feedback_error(error: &anyhow::Error, on_config: SafeToolError) -> SafeToolError {
    let kind = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<VyaneError>())
        .map(|error| error.kind);
    match kind {
        Some(ErrorKind::NotFound) => SafeToolError::run_not_found(),
        Some(ErrorKind::Config) => on_config,
        _ => SafeToolError::from_kind(ErrorKind::Other),
    }
}

fn broadcast_error_item(selector: String, error: &anyhow::Error) -> BroadcastToolItem {
    BroadcastToolItem {
        target: selector,
        record: None,
        output: None,
        status: Some("error"),
        error: Some(classify_service_error(error)),
    }
}

// `Future` must be in scope for the `#[tool]` macro's async rewriting. Keep it
// as a private import alias so the surface API stays clean.
#[allow(dead_code)]
type _FutureMustBeInScope = Box<dyn Future<Output = ()> + Send>;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rmcp::model::CallToolRequestParams;
    use vyane_core::Sandbox;
    use vyane_service::StoragePaths;

    fn receipt_run_view(run_id: &str) -> RunView {
        let now = chrono::Utc::now();
        RunView::from(vyane_core::RunRecord {
            run_id: run_id.into(),
            owner: "local".into(),
            started_at: now,
            finished_at: now,
            task_digest: "digest".into(),
            task_preview: None,
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            target: vyane_core::Target {
                provider: vyane_core::ProviderId::new("provider"),
                protocol: vyane_core::Protocol::OpenaiChat,
                harness: None,
                model: vyane_core::ModelId::new("model"),
            },
            transport: vyane_core::AdapterTransport::DirectHttp,
            attempts: Vec::new(),
            status: RunStatus::Success,
            usage: None,
            cost_usd: None,
            session_id: None,
            output_chars: Some(2_000_000),
            error: None,
            effective_model: None,
            labels: Default::default(),
        })
    }

    fn workflow_args(
        workflow_toml: String,
        prompt_files: Vec<WorkflowPromptSourceArgs>,
        vars: BTreeMap<String, String>,
    ) -> WorkflowSubmitArgs {
        WorkflowSubmitArgs {
            caller_id: WorkflowRunId::generate().to_string(),
            workflow_toml,
            prompt_files,
            vars,
        }
    }

    #[test]
    fn workflow_submission_runtime_budgets_cover_each_field_and_aggregate() {
        assert!(
            workflow_submit_request(workflow_args(
                "x".repeat(MAX_WORKFLOW_TOML_BYTES),
                Vec::new(),
                BTreeMap::new(),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".repeat(MAX_WORKFLOW_TOML_BYTES + 1),
                Vec::new(),
                BTreeMap::new(),
            ))
            .is_err()
        );

        let max_prompt = WorkflowPromptSourceArgs {
            path: "prompt.txt".to_string(),
            content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES),
        };
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                vec![max_prompt],
                BTreeMap::new(),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                vec![WorkflowPromptSourceArgs {
                    path: "prompt.txt".to_string(),
                    content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES + 1),
                }],
                BTreeMap::new(),
            ))
            .is_err()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                vec![WorkflowPromptSourceArgs {
                    path: "p".repeat(MAX_WORKFLOW_SOURCE_PATH_BYTES),
                    content: String::new(),
                }],
                BTreeMap::new(),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                vec![WorkflowPromptSourceArgs {
                    path: "p".repeat(MAX_WORKFLOW_SOURCE_PATH_BYTES + 1),
                    content: String::new(),
                }],
                BTreeMap::new(),
            ))
            .is_err()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                vec![WorkflowPromptSourceArgs {
                    path: "../escape".to_string(),
                    content: String::new(),
                }],
                BTreeMap::new(),
            ))
            .is_err()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                (0..MAX_WORKFLOW_SOURCES)
                    .map(|index| WorkflowPromptSourceArgs {
                        path: format!("{index}.txt"),
                        content: String::new(),
                    })
                    .collect(),
                BTreeMap::new(),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                (0..=MAX_WORKFLOW_SOURCES)
                    .map(|index| WorkflowPromptSourceArgs {
                        path: format!("{index}.txt"),
                        content: String::new(),
                    })
                    .collect(),
                BTreeMap::new(),
            ))
            .is_err()
        );
        let exact_source_total = vec![
            WorkflowPromptSourceArgs {
                path: "0".to_string(),
                content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES),
            },
            WorkflowPromptSourceArgs {
                path: "1".to_string(),
                content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES),
            },
            WorkflowPromptSourceArgs {
                path: "2".to_string(),
                content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES),
            },
            WorkflowPromptSourceArgs {
                path: "3".to_string(),
                content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES - 5),
            },
        ];
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                exact_source_total,
                BTreeMap::new(),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                (0..4)
                    .map(|index| WorkflowPromptSourceArgs {
                        path: format!("{index}.txt"),
                        content: "x".repeat(MAX_WORKFLOW_PROMPT_BYTES),
                    })
                    .collect(),
                BTreeMap::new(),
            ))
            .is_err()
        );

        let max_vars = (0..MAX_WORKFLOW_VARS)
            .map(|index| (format!("k{index}"), "v".to_string()))
            .collect();
        assert!(
            workflow_submit_request(workflow_args("x".to_string(), Vec::new(), max_vars,)).is_ok()
        );
        let too_many_vars = (0..=MAX_WORKFLOW_VARS)
            .map(|index| (format!("k{index}"), "v".to_string()))
            .collect();
        assert!(
            workflow_submit_request(workflow_args("x".to_string(), Vec::new(), too_many_vars,))
                .is_err()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                Vec::new(),
                BTreeMap::from([("k".repeat(MAX_WORKFLOW_VAR_KEY_BYTES), "v".to_string(),)]),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                Vec::new(),
                BTreeMap::from([("k".repeat(MAX_WORKFLOW_VAR_KEY_BYTES + 1), "v".to_string(),)]),
            ))
            .is_err()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                Vec::new(),
                BTreeMap::from([("k".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES),)]),
            ))
            .is_ok()
        );
        assert!(
            workflow_submit_request(workflow_args(
                "x".to_string(),
                Vec::new(),
                BTreeMap::from([(
                    "k".to_string(),
                    "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES + 1),
                )]),
            ))
            .is_err()
        );
        let exact_vars = BTreeMap::from([
            ("a".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            ("b".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            ("c".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            (
                "d".to_string(),
                "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES - 4),
            ),
        ]);
        assert!(
            workflow_submit_request(workflow_args("x".to_string(), Vec::new(), exact_vars,))
                .is_ok()
        );
        let oversized_vars = BTreeMap::from([
            ("a".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            ("b".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            ("c".to_string(), "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES)),
            (
                "d".to_string(),
                "v".repeat(MAX_WORKFLOW_VAR_VALUE_BYTES - 3),
            ),
        ]);
        assert!(
            workflow_submit_request(workflow_args("x".to_string(), Vec::new(), oversized_vars,))
                .is_err()
        );
    }

    #[test]
    fn sandbox_defaults_to_read_only() {
        assert_eq!(parse_sandbox(None).unwrap(), Sandbox::ReadOnly);
        assert_eq!(parse_sandbox(Some("read_only")).unwrap(), Sandbox::ReadOnly);
        assert_eq!(parse_sandbox(Some("read-only")).unwrap(), Sandbox::ReadOnly);
    }

    #[test]
    fn sandbox_parses_write_and_full() {
        assert_eq!(parse_sandbox(Some("write")).unwrap(), Sandbox::Write);
        assert_eq!(parse_sandbox(Some("full")).unwrap(), Sandbox::Full);
        assert!(parse_sandbox(Some("unknown")).is_err());
    }

    #[test]
    fn status_parses_known_spells() {
        assert_eq!(parse_status("success").unwrap(), RunStatus::Success);
        assert_eq!(parse_status("error").unwrap(), RunStatus::Error);
        assert_eq!(parse_status("timeout").unwrap(), RunStatus::Timeout);
        assert_eq!(parse_status("cancelled").unwrap(), RunStatus::Cancelled);
        assert_eq!(parse_status("canceled").unwrap(), RunStatus::Cancelled);
        assert_eq!(parse_status("interrupted").unwrap(), RunStatus::Interrupted);
    }

    #[test]
    fn status_unknown_is_rejected() {
        assert!(parse_status("nope").is_err());
        assert!(parse_status("").is_err());
    }

    #[test]
    fn history_args_default_limit_is_twenty() {
        // serde(default) is exercised through the JSON round-trip below, but
        // pinning the helper here documents the contract.
        assert_eq!(default_history_limit(), 20);
    }

    #[test]
    fn history_args_fill_default_limit_when_absent() {
        let json = r#"{"status":"success"}"#;
        let args: HistoryArgs = serde_json::from_str(json).unwrap();
        assert_eq!(args.limit, 20);
        assert_eq!(args.status.as_deref(), Some("success"));
    }

    #[test]
    fn strict_argument_structs_reject_unknown_fields() {
        assert!(
            serde_json::from_str::<DispatchArgs>(
                r#"{"task":"hi","target":"default","surprise":true}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<BroadcastArgs>(
                r#"{"task":"hi","targets":"a,b","surprise":true}"#,
            )
            .is_err()
        );
        assert!(serde_json::from_str::<HistoryArgs>(r#"{"surprise":true}"#).is_err());
        assert!(serde_json::from_str::<RouteArgs>(r#"{"task":"hi","surprise":true}"#).is_err());
        assert!(serde_json::from_str::<CheckArgs>(r#"{"surprise":true}"#).is_err());
        assert!(serde_json::from_str::<DecomposeArgs>(r#"{"surprise":true}"#).is_err());
        assert!(
            serde_json::from_str::<CollaborateArgs>(
                r#"{"task":"t","participants":["a/b"],"workdir":"x"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<DecomposeArgs>(
                r#"{"plan":{"subtasks":[{"name":"a","task":"t","workdir":"x"}]}}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<DecomposeArgs>(r#"{"plan":{"subtasks":[],"extra":1}}"#,)
                .is_err()
        );
    }

    #[test]
    fn history_filter_rejects_unknown_status_and_out_of_range_limits() {
        for limit in [0, 1_001] {
            let error = history_filter(HistoryArgs {
                limit,
                ..HistoryArgs::default()
            })
            .unwrap_err();
            assert_eq!(error.code, PublicErrorCode::InvalidArgument);
            assert_eq!(error.message, "limit must be between 1 and 1000");
        }

        let error = history_filter(HistoryArgs {
            status: Some("unknown".into()),
            ..HistoryArgs::default()
        })
        .unwrap_err();
        assert_eq!(error.code, PublicErrorCode::InvalidArgument);

        let filter = history_filter(HistoryArgs {
            limit: 1_000,
            status: Some("success".into()),
            provider: Some("openai".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(filter.limit, Some(1_000));
        assert_eq!(filter.status, Some(RunStatus::Success));
        assert_eq!(filter.provider.as_deref(), Some("openai"));
    }

    #[test]
    fn broadcast_target_count_and_bytes_are_bounded_before_execution() {
        assert!(validate_broadcast_targets("one").is_ok());
        assert!(validate_broadcast_targets(&vec!["x"; 64].join(",")).is_ok());
        assert!(validate_broadcast_targets("").is_err());
        assert!(validate_broadcast_targets(&vec!["x"; 65].join(",")).is_err());
        assert!(validate_broadcast_targets(&"x".repeat(MAX_BROADCAST_TARGETS_BYTES + 1)).is_err());
        assert!(validate_broadcast_targets(&"x".repeat(MAX_EXECUTION_TARGET_BYTES)).is_ok());
        assert!(validate_broadcast_targets(&"x".repeat(MAX_EXECUTION_TARGET_BYTES + 1)).is_err());
    }

    fn dispatch_base() -> DispatchArgs {
        DispatchArgs {
            task: "hello".into(),
            target: Some("default".into()),
            profile: None,
            harness: None,
            model: None,
            workdir: None,
            sandbox: None,
            session: None,
            system: None,
            timeout_secs: None,
            labels: Vec::new(),
            route_stage: None,
            route_tier: None,
            route_tags: Vec::new(),
            route_candidates: Vec::new(),
            allow_frontier: None,
            effort: None,
        }
    }

    fn broadcast_base() -> BroadcastArgs {
        BroadcastArgs {
            task: "hello".into(),
            targets: "a,b".into(),
            workdir: None,
            sandbox: None,
            system: None,
            timeout_secs: None,
            effort: None,
        }
    }

    fn assert_execution_limit(result: std::result::Result<(), SafeToolError>) {
        let error = result.unwrap_err();
        assert_eq!(error.code, PublicErrorCode::InvalidArgument);
        assert_eq!(error.message, "execution input exceeds the safety limit");
    }

    #[test]
    fn dispatch_labels_share_the_service_label_rule_without_echo() {
        const CANARY: &str = "MCP_LABEL_CANARY";
        for labels in [
            vec![CANARY.to_string()],
            vec![format!("team\n{CANARY}=ops")],
            vec![format!("team=ops\u{1b}[2J{CANARY}")],
            vec![format!(" {CANARY}=ops")],
        ] {
            let mut args = dispatch_base();
            args.labels = labels;
            let error = validate_dispatch_inputs(&args).unwrap_err();
            assert_eq!(error.code, PublicErrorCode::InvalidArgument);
            assert!(!error.message.contains(CANARY), "{}", error.message);
        }
        let mut hint = dispatch_base();
        hint.route_tags = vec![format!("tag\n{CANARY}")];
        assert!(validate_dispatch_inputs(&hint).is_err());

        let mut valid = dispatch_base();
        valid.labels = vec!["my team=ops = blue".into(), "empty=".into()];
        valid.route_tags = vec!["security".into()];
        assert!(validate_dispatch_inputs(&valid).is_ok());
    }

    #[test]
    fn execution_inputs_use_workflow_field_budgets() {
        assert!(validate_dispatch_inputs(&dispatch_base()).is_ok());
        let mut at_limit = dispatch_base();
        at_limit.task = "x".repeat(MAX_EXECUTION_TASK_BYTES);
        at_limit.target = Some("t".repeat(MAX_EXECUTION_TARGET_BYTES));
        at_limit.workdir = Some("w".repeat(MAX_EXECUTION_WORKDIR_BYTES));
        at_limit.system = Some("s".repeat(MAX_EXECUTION_SYSTEM_BYTES));
        at_limit.route_stage = Some("g".repeat(MAX_EXECUTION_TARGET_BYTES));
        at_limit.route_tier = Some("economy".into());
        at_limit.route_tags = vec!["tag".into(); MAX_EXECUTION_ROUTE_VALUES];
        at_limit.route_candidates = vec!["profile".into(); MAX_EXECUTION_ROUTE_VALUES];
        assert!(validate_dispatch_inputs(&at_limit).is_ok());

        let mut oversize_task = dispatch_base();
        oversize_task.task = "x".repeat(MAX_EXECUTION_TASK_BYTES + 1);
        assert_execution_limit(validate_dispatch_inputs(&oversize_task));
        let mut oversize_target = dispatch_base();
        oversize_target.target = Some("t".repeat(MAX_EXECUTION_TARGET_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_target));
        let mut oversize_workdir = dispatch_base();
        oversize_workdir.workdir = Some("w".repeat(MAX_EXECUTION_WORKDIR_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_workdir));
        let mut oversize_system = dispatch_base();
        oversize_system.system = Some("s".repeat(MAX_EXECUTION_SYSTEM_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_system));
        let mut oversize_stage = dispatch_base();
        oversize_stage.route_stage = Some("g".repeat(MAX_EXECUTION_TARGET_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_stage));
        let mut oversize_tier = dispatch_base();
        oversize_tier.route_tier = Some("r".repeat(MAX_EXECUTION_TARGET_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_tier));
        let mut oversize_tags = dispatch_base();
        oversize_tags.route_tags = vec!["tag".into(); MAX_EXECUTION_ROUTE_VALUES + 1];
        assert_execution_limit(validate_dispatch_inputs(&oversize_tags));
        let mut oversize_tag = dispatch_base();
        oversize_tag.route_tags = vec!["t".repeat(MAX_EXECUTION_TARGET_BYTES + 1)];
        assert_execution_limit(validate_dispatch_inputs(&oversize_tag));
        let mut oversize_candidates = dispatch_base();
        oversize_candidates.route_candidates =
            vec!["profile".into(); MAX_EXECUTION_ROUTE_VALUES + 1];
        assert_execution_limit(validate_dispatch_inputs(&oversize_candidates));

        let mut session_at_limit = dispatch_base();
        session_at_limit.session = Some("s".repeat(MAX_EXECUTION_SESSION_BYTES));
        assert!(validate_dispatch_inputs(&session_at_limit).is_ok());
        let mut oversize_session = dispatch_base();
        oversize_session.session = Some("s".repeat(MAX_EXECUTION_SESSION_BYTES + 1));
        assert_execution_limit(validate_dispatch_inputs(&oversize_session));

        let mut labels_at_limit = dispatch_base();
        labels_at_limit.labels = (0..MAX_EXECUTION_LABELS)
            .map(|index| format!("k{index}=v"))
            .collect();
        assert!(validate_dispatch_inputs(&labels_at_limit).is_ok());
        let mut too_many_labels = dispatch_base();
        too_many_labels.labels = (0..=MAX_EXECUTION_LABELS)
            .map(|index| format!("k{index}=v"))
            .collect();
        assert_execution_limit(validate_dispatch_inputs(&too_many_labels));
        let mut oversize_label = dispatch_base();
        oversize_label.labels = vec![format!("k={}", "v".repeat(MAX_EXECUTION_LABEL_BYTES - 1))];
        assert_execution_limit(validate_dispatch_inputs(&oversize_label));

        let mut normal_broadcast = broadcast_base();
        normal_broadcast.workdir = Some("/tmp".into());
        normal_broadcast.system = Some("be terse".into());
        assert!(validate_broadcast_inputs(&normal_broadcast).is_ok());
        let mut broadcast_at_limit = broadcast_base();
        broadcast_at_limit.task = "x".repeat(MAX_EXECUTION_TASK_BYTES);
        broadcast_at_limit.targets = "t".repeat(MAX_EXECUTION_TARGET_BYTES);
        broadcast_at_limit.workdir = Some("w".repeat(MAX_EXECUTION_WORKDIR_BYTES));
        broadcast_at_limit.system = Some("s".repeat(MAX_EXECUTION_SYSTEM_BYTES));
        assert!(validate_broadcast_inputs(&broadcast_at_limit).is_ok());
        let mut oversize_broadcast_task = broadcast_base();
        oversize_broadcast_task.task = "x".repeat(MAX_EXECUTION_TASK_BYTES + 1);
        assert_execution_limit(validate_broadcast_inputs(&oversize_broadcast_task));
        let mut oversize_broadcast_system = broadcast_base();
        oversize_broadcast_system.system = Some("s".repeat(MAX_EXECUTION_SYSTEM_BYTES + 1));
        assert_execution_limit(validate_broadcast_inputs(&oversize_broadcast_system));
        let mut oversize_broadcast_workdir = broadcast_base();
        oversize_broadcast_workdir.workdir = Some("w".repeat(MAX_EXECUTION_WORKDIR_BYTES + 1));
        assert_execution_limit(validate_broadcast_inputs(&oversize_broadcast_workdir));

        let dispatch_schema = rmcp::handler::server::tool::schema_for_type::<DispatchArgs>();
        let dispatch_properties = dispatch_schema["properties"].as_object().unwrap();
        assert_eq!(
            dispatch_properties["task"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TASK_BYTES)
        );
        assert_eq!(
            dispatch_properties["target"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TARGET_BYTES)
        );
        assert_eq!(
            dispatch_properties["workdir"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_WORKDIR_BYTES)
        );
        assert_eq!(
            dispatch_properties["system"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_SYSTEM_BYTES)
        );
        assert_eq!(
            dispatch_properties["route_stage"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TARGET_BYTES)
        );
        assert_eq!(
            dispatch_properties["route_tier"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TARGET_BYTES)
        );
        assert_eq!(
            dispatch_properties["route_tags"]["maxItems"],
            serde_json::json!(MAX_EXECUTION_ROUTE_VALUES)
        );
        assert_eq!(
            dispatch_properties["route_tags"]["items"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TARGET_BYTES)
        );
        assert_eq!(
            dispatch_properties["route_candidates"]["maxItems"],
            serde_json::json!(MAX_EXECUTION_ROUTE_VALUES)
        );
        assert_eq!(
            dispatch_properties["route_candidates"]["items"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TARGET_BYTES)
        );
        assert_eq!(
            dispatch_properties["session"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_SESSION_BYTES)
        );
        assert_eq!(
            dispatch_properties["labels"]["maxItems"],
            serde_json::json!(MAX_EXECUTION_LABELS)
        );
        assert_eq!(
            dispatch_properties["labels"]["items"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_LABEL_BYTES)
        );
        let broadcast_schema = rmcp::handler::server::tool::schema_for_type::<BroadcastArgs>();
        let broadcast_properties = broadcast_schema["properties"].as_object().unwrap();
        assert_eq!(
            broadcast_properties["task"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_TASK_BYTES)
        );
        assert_eq!(
            broadcast_properties["targets"]["maxLength"],
            serde_json::json!(MAX_BROADCAST_TARGETS_BYTES)
        );
        assert_eq!(
            broadcast_properties["workdir"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_WORKDIR_BYTES)
        );
        assert_eq!(
            broadcast_properties["system"]["maxLength"],
            serde_json::json!(MAX_EXECUTION_SYSTEM_BYTES)
        );
    }

    #[test]
    fn dispatch_args_optional_fields_default_to_none() {
        let json = r#"{"task":"hi","target":"default"}"#;
        let args: DispatchArgs = serde_json::from_str(json).unwrap();
        assert_eq!(args.task, "hi");
        assert_eq!(args.target.as_deref(), Some("default"));
        assert!(args.profile.is_none());
        assert!(args.harness.is_none());
        assert!(args.model.is_none());
        assert!(args.workdir.is_none());
        assert!(args.sandbox.is_none());
        assert!(args.session.is_none());
        assert!(args.system.is_none());
        assert!(args.timeout_secs.is_none());
        assert!(args.labels.is_empty());
        assert!(args.route_stage.is_none());
        assert!(args.route_tier.is_none());
        assert!(args.route_tags.is_empty());
        assert!(args.route_candidates.is_empty());
        assert!(args.allow_frontier.is_none());
    }

    #[test]
    fn route_args_optional_fields_default_to_none_or_empty() {
        let args: RouteArgs = serde_json::from_str(r#"{"task":"review code"}"#).unwrap();
        assert_eq!(args.task, "review code");
        assert!(args.stage.is_none());
        assert!(args.changed_files.is_none());
        assert!(args.dependency_edges.is_none());
        assert!(args.retry_count.is_none());
        assert!(args.tier.is_none());
        assert!(args.tags.is_empty());
        assert!(args.candidates.is_empty());
        assert!(args.allow_frontier.is_none());
        let _: CheckArgs = serde_json::from_str("{}").unwrap();
    }

    #[test]
    fn dispatch_params_round_trip_through_args() {
        let json = r#"{
            "task":"write tests",
            "target":"codex",
            "workdir":"/tmp",
            "sandbox":"write",
            "session":"s1",
            "system":"be terse",
            "timeout_secs":30,
            "labels":["ticket=42","routing.allow_frontier=true"],
            "route_stage":"review",
            "route_tags":["security","rust"],
            "route_candidates":["reviewer"],
            "allow_frontier":false
        }"#;
        let args: DispatchArgs = serde_json::from_str(json).unwrap();
        let labels = dispatch_labels(&args);
        let target = resolve_mcp_dispatch_target(&args);
        let params = DispatchParams {
            task: args.task,
            target,
            harness: args.harness,
            model: args.model,
            workdir: args.workdir.map(Into::into),
            sandbox: parse_optional_sandbox(args.sandbox.as_deref()).unwrap(),
            session: args.session,
            system: args.system,
            timeout_secs: args.timeout_secs,
            labels,
            effort: None,
        };
        assert_eq!(params.task, "write tests");
        assert_eq!(params.target, "codex");
        assert_eq!(
            params.workdir.as_deref(),
            Some(std::path::Path::new("/tmp"))
        );
        assert_eq!(params.sandbox, Some(Sandbox::Write));
        assert_eq!(params.session.as_deref(), Some("s1"));
        assert_eq!(params.system.as_deref(), Some("be terse"));
        assert_eq!(params.timeout_secs, Some(30));
        assert!(params.labels.iter().any(|label| label == "ticket=42"));
        assert!(
            params
                .labels
                .iter()
                .any(|label| label == "routing.stage=review")
        );
        assert!(
            params
                .labels
                .iter()
                .any(|label| label == "routing.tags=security,rust")
        );
        assert!(
            params
                .labels
                .iter()
                .any(|label| label == "routing.candidates=reviewer")
        );
        let frontier_labels = params
            .labels
            .iter()
            .filter(|label| label.starts_with("routing.allow_frontier="))
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(frontier_labels, vec!["routing.allow_frontier=false"]);
    }

    #[test]
    fn anyhow_canary_is_not_exposed_by_error_envelope() {
        const CANARY: &str = "CANARY_SECRET_VALUE";
        let source = anyhow::anyhow!(CANARY);
        let payload = result_payload(error_json(classify_service_error(&source)));
        assert_eq!(payload["status"], "error");
        assert_eq!(payload["error"]["code"], "internal");
        assert_eq!(payload["error"]["message"], "operation failed");
        assert!(!payload.to_string().contains(CANARY));
        assert!(payload["error"]["message"].as_str().unwrap().len() <= 64);
    }

    #[test]
    fn diagnostics_payload_cap_accepts_exact_limit_and_rejects_one_more_byte() {
        let empty = serde_json::to_string_pretty(&serde_json::json!({ "value": "" })).unwrap();
        let exact_value_bytes = DIAGNOSTIC_MAX_OUTPUT_BYTES - empty.len();
        let exact = serde_json::json!({ "value": "x".repeat(exact_value_bytes) });
        assert_eq!(
            serde_json::to_string_pretty(&exact).unwrap().len(),
            DIAGNOSTIC_MAX_OUTPUT_BYTES
        );
        let exact_result = diagnostic_success_json(&exact);
        assert_eq!(exact_result.is_error, Some(false));
        assert!(result_payload(exact_result).get("value").is_some());

        let overflow_value = format!(
            "CANARY_OVERFLOW{}",
            "x".repeat(exact_value_bytes + 1 - "CANARY_OVERFLOW".len())
        );
        let overflow_payload = serde_json::json!({ "value": overflow_value });
        assert_eq!(
            serde_json::to_string_pretty(&overflow_payload)
                .unwrap()
                .len(),
            DIAGNOSTIC_MAX_OUTPUT_BYTES + 1
        );
        let overflow = diagnostic_success_json(&overflow_payload);
        let wire = serde_json::to_string(&overflow).unwrap();
        assert!(!wire.contains("CANARY_OVERFLOW"));
        assert_eq!(
            result_payload(overflow),
            serde_json::json!({
                "status": "error",
                "error": {
                    "code": "limit_exceeded",
                    "message": "diagnostic safety limit exceeded",
                }
            })
        );
    }

    #[test]
    fn generic_tool_payload_cap_rejects_content_without_echoing_it() {
        let empty = serde_json::to_string_pretty(&serde_json::json!({ "value": "" })).unwrap();
        let exact_value_bytes = MAX_TOOL_OUTPUT_BYTES - empty.len();
        let exact = serde_json::json!({ "value": "x".repeat(exact_value_bytes) });
        assert_eq!(
            serde_json::to_string_pretty(&exact).unwrap().len(),
            MAX_TOOL_OUTPUT_BYTES
        );
        assert!(result_payload(success_json(&exact)).get("value").is_some());

        let overflow_value = format!(
            "CANARY_TOOL_OVERFLOW{}",
            "x".repeat(exact_value_bytes + 1 - "CANARY_TOOL_OVERFLOW".len())
        );
        let overflow_payload = serde_json::json!({ "value": overflow_value });
        let overflow = success_json(&overflow_payload);
        let wire = serde_json::to_string(&overflow).unwrap();
        assert!(!wire.contains("CANARY_TOOL_OVERFLOW"));
        assert_eq!(
            result_payload(overflow),
            serde_json::json!({
                "status": "error",
                "error": {
                    "code": "limit_exceeded",
                    "message": "tool result safety limit exceeded",
                }
            })
        );

        let mut writer = BoundedJsonWriter::new(32);
        assert!(
            serde_json::to_writer_pretty(
                &mut writer,
                &serde_json::json!({ "value": "x".repeat(1024) }),
            )
            .is_err()
        );
        assert!(writer.exceeded);
        assert!(writer.bytes.len() <= 32);
    }

    #[test]
    fn oversized_executed_dispatch_returns_receipt_instead_of_retryable_error() {
        let payload = DispatchToolOutput {
            operation_status: "completed",
            record: receipt_run_view("run-receipt"),
            output: Some(format!(
                "CANARY_EXECUTED_OUTPUT{}",
                "x".repeat(MAX_TOOL_OUTPUT_BYTES)
            )),
            output_omitted: false,
            detail_omitted: false,
        };
        let fallback = DispatchExecutionReceipt {
            operation_status: "completed",
            receipt: RunReceipt::from(&payload.record),
            output_omitted: true,
            detail_omitted: true,
        };
        let result = execution_success_json(&payload, &fallback);
        let wire = serde_json::to_string(&result).unwrap();
        let body = result_payload(result);
        assert_eq!(body["operation_status"], "completed");
        assert_eq!(body["receipt"]["run_id"], "run-receipt");
        assert_eq!(body["receipt"]["run_status"], "success");
        assert_eq!(body["output_omitted"], true);
        assert_eq!(body["detail_omitted"], true);
        assert!(body.get("error").is_none());
        assert!(!wire.contains("CANARY_EXECUTED_OUTPUT"));
        assert!(wire.len() < MAX_TOOL_OUTPUT_BYTES);
    }

    #[test]
    fn oversized_executed_broadcast_preserves_all_bounded_receipts() {
        let items = (0..MAX_BROADCAST_TARGETS)
            .map(|index| BroadcastToolItem {
                target: format!("target-{index}"),
                record: Some(receipt_run_view(&format!("run-{index}"))),
                output: Some(format!(
                    "CANARY_BROADCAST_OUTPUT_{index}_{}",
                    "x".repeat(20 * 1024)
                )),
                status: None,
                error: None,
            })
            .collect::<Vec<_>>();
        let payload = BroadcastToolOutput {
            operation_status: "completed",
            items,
            detail_omitted: false,
        };
        let fallback = BroadcastExecutionReceipt {
            operation_status: "completed",
            items: payload
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| BroadcastReceiptItem {
                    index,
                    receipt: item.record.as_ref().map(RunReceipt::from),
                    error: item.error,
                    output_omitted: item.output.is_some(),
                })
                .collect(),
            detail_omitted: true,
        };
        let result = execution_success_json(&payload, &fallback);
        let wire = serde_json::to_string(&result).unwrap();
        let body = result_payload(result);
        assert_eq!(body["operation_status"], "completed");
        assert_eq!(body["detail_omitted"], true);
        assert_eq!(
            body["items"].as_array().unwrap().len(),
            MAX_BROADCAST_TARGETS
        );
        assert_eq!(body["items"][63]["index"], 63);
        assert_eq!(body["items"][63]["receipt"]["run_id"], "run-63");
        assert_eq!(body["items"][63]["output_omitted"], true);
        assert!(body.get("error").is_none());
        assert!(!wire.contains("CANARY_BROADCAST_OUTPUT"));
        assert!(wire.len() < MAX_TOOL_OUTPUT_BYTES);
    }

    #[test]
    fn typed_error_chain_is_classified_without_exposing_messages() {
        const CANARY: &str = "CANARY_CONFIG_VALUE";
        let error = anyhow::Error::new(VyaneError::config(CANARY)).context("CANARY_CONTEXT_VALUE");
        let payload = result_payload(error_json(classify_service_error(&error)));
        assert_eq!(payload["error"]["code"], "config_invalid");
        assert_eq!(
            payload["error"]["message"],
            "vyane configuration is invalid"
        );
        assert!(!payload.to_string().contains("CANARY"));

        let cancelled = anyhow::Error::new(VyaneError::cancelled());
        let payload = result_payload(error_json(classify_service_error(&cancelled)));
        assert_eq!(payload["error"]["code"], "cancelled");

        let not_found =
            anyhow::Error::new(VyaneError::new(ErrorKind::NotFound, "CANARY_MISSING_VALUE"));
        let payload = result_payload(error_json(classify_service_error(&not_found)));
        assert_eq!(payload["error"]["code"], "invalid_argument");
        assert!(!payload.to_string().contains("CANARY"));
    }

    #[test]
    fn broadcast_item_failure_has_safe_structured_shape() {
        const CANARY: &str = "CANARY_BROADCAST_VALUE";
        let item = serde_json::to_value(broadcast_error_item(
            "missing-target".into(),
            &anyhow::anyhow!(CANARY),
        ))
        .unwrap();
        assert_eq!(item["target"], "missing-target");
        assert_eq!(item["status"], "error");
        assert_eq!(item["error"]["code"], "internal");
        assert_eq!(item["error"]["message"], "operation failed");
        assert!(!item.to_string().contains(CANARY));
        assert!(item.get("record").is_none());
        assert!(item["error"].is_object());
    }

    #[tokio::test]
    async fn real_mcp_handler_redacts_structural_argument_errors_and_keeps_schemas()
    -> anyhow::Result<()> {
        const TYPE_CANARY: &str = "CANARY_TYPE_VALUE";
        const FIELD_CANARY: &str = "CANARY_UNKNOWN_FIELD_TOKEN";
        const PATH_CANARY: &str = "CANARY_CONFIG_PATH.toml";
        const URL_CANARY: &str = "https://CANARY_BASE_URL.invalid/v1";
        const ENV_CANARY: &str = "CANARY_API_KEY_ENV";
        const SECRET_CANARY: &str = "CANARY_SECRET_VALUE";
        const TASK_CANARY: &str = "CANARY_TASK_PROMPT";
        const TAG_CANARY: &str = "CANARY_RAW_ROUTE_TAG";

        let test_root = std::env::temp_dir().join(format!(
            "vyane-mcp-safe-args-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&test_root)?;
        let config_path = test_root.join(PATH_CANARY);
        std::fs::write(
            &config_path,
            format!(
                r#"
                [providers.safe-provider]
                base_url = "{URL_CANARY}"
                api_key_env = "{ENV_CANARY}"
                auth_style = "bearer"
                protocol = "openai_chat"
                default_model = "safe-model"

                [profiles.safe-profile]
                provider = "safe-provider"
                model = "safe-model"
                tier = "economy"
                tags = ["code"]

                [profiles.bad-codex]
                provider = "safe-provider"
                protocol = "anthropic_messages"
                harness = "codex-cli"
                model = "safe-model"

                [profiles.bad-custom]
                provider = "safe-provider"
                harness = "custom-shell"
                model = "safe-model"
                "#,
            ),
        )?;
        std::fs::write(
            test_root.join("secrets.env"),
            format!("{ENV_CANARY}={SECRET_CANARY}\n"),
        )?;
        let loaded = vyane_service::load_config(Some(&config_path))?;
        let service = VyaneService::from_loaded_with_paths(
            loaded,
            StoragePaths::from_data_dir(test_root.join("data")),
        )?;
        let observer = service.clone();

        let (server_transport, client_transport) = tokio::io::duplex(512 * 1024);
        let server = VyaneMcpServer::new(service);
        let server_handle = tokio::spawn(async move {
            server.serve(server_transport).await?.waiting().await?;
            anyhow::Ok(())
        });
        let client =
            <() as rmcp::ServiceExt<rmcp::RoleClient>>::serve((), client_transport).await?;

        let tools = client.list_all_tools().await?;
        assert_eq!(tools.len(), 13);
        for tool in &tools {
            let expected = match tool.name.as_ref() {
                "vyane_dispatch" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<DispatchArgs>,
                >(),
                "vyane_broadcast" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<BroadcastArgs>,
                >(),
                "vyane_history" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<HistoryArgs>,
                >(),
                "vyane_session_inspect" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<SessionInspectArgs>,
                >(),
                "vyane_sessions" => {
                    rmcp::handler::server::tool::schema_for_type::<rmcp::model::EmptyObject>()
                }
                "vyane_route" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<RouteArgs>,
                >(),
                "vyane_roundtable" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<RoundtableArgs>,
                >(),
                "vyane_decompose" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<DecomposeArgs>,
                >(),
                "vyane_collaborate" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<CollaborateArgs>,
                >(),
                "vyane_check" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<CheckArgs>,
                >(),
                "vyane_workflow_plan" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<WorkflowPlanArgs>,
                >(),
                "vyane_feedback" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<FeedbackArgs>,
                >(),
                "vyane_outcomes" => rmcp::handler::server::tool::schema_for_type::<
                    rmcp::handler::server::wrapper::Parameters<OutcomesArgs>,
                >(),
                other => panic!("unexpected tool {other}"),
            };
            assert_eq!(tool.input_schema.as_ref(), expected.as_ref());
            assert!(tool.description.is_some());
            if tool.name.as_ref() == "vyane_feedback" {
                assert_eq!(
                    tool.input_schema.get("additionalProperties"),
                    Some(&serde_json::json!(false))
                );
                assert_eq!(
                    tool.input_schema["required"],
                    serde_json::json!(["run_id", "rating"])
                );
                let properties = tool.input_schema["properties"].as_object().unwrap();
                assert_eq!(properties["rating"]["minimum"], 1);
                assert_eq!(properties["rating"]["maximum"], 5);
                assert_eq!(properties["run_id"]["maxLength"], 256);
                let mut names: Vec<_> = properties.keys().cloned().collect();
                names.sort();
                assert_eq!(names, ["rating", "run_id", "source"]);
            }
            if tool.name.as_ref() == "vyane_outcomes" {
                assert_eq!(
                    tool.input_schema.get("additionalProperties"),
                    Some(&serde_json::json!(false))
                );
                assert!(tool.input_schema.get("required").is_none());
                let properties = tool.input_schema["properties"].as_object().unwrap();
                let mut names: Vec<_> = properties.keys().cloned().collect();
                names.sort();
                assert_eq!(
                    names,
                    [
                        "group_by",
                        "include_auto_ratings",
                        "provider",
                        "since",
                        "status",
                        "until"
                    ]
                );
            }
            if tool.name.as_ref() == "vyane_route" {
                assert_eq!(
                    tool.input_schema.get("additionalProperties"),
                    Some(&serde_json::json!(false))
                );
                let properties = tool.input_schema["properties"].as_object().unwrap();
                assert_eq!(properties["task"]["minLength"], 1);
                assert_eq!(properties["task"]["maxLength"], 65_536);
                assert_eq!(properties["changed_files"]["maximum"], 1_000_000);
                assert_eq!(properties["tags"]["maxItems"], 64);
                assert_eq!(properties["candidates"]["maxItems"], 64);
                assert_eq!(properties["tags"]["items"]["$ref"], "#/$defs/RouteValue");
                assert_eq!(
                    properties["candidates"]["items"]["$ref"],
                    "#/$defs/RouteValue"
                );
                assert_eq!(tool.input_schema["$defs"]["RouteValue"]["maxLength"], 256);
            }
            if tool.name.as_ref() == "vyane_check" {
                assert_eq!(
                    tool.input_schema.get("additionalProperties"),
                    Some(&serde_json::json!(false))
                );
                let properties = tool.input_schema["properties"].as_object().unwrap();
                assert_eq!(
                    properties.keys().collect::<Vec<_>>(),
                    ["include_capabilities"]
                );
                assert_eq!(properties["include_capabilities"]["type"], "boolean");
                assert_eq!(properties["include_capabilities"]["default"], false);
                assert!(
                    tool.input_schema
                        .get("required")
                        .is_none_or(|required| required.as_array().is_some_and(Vec::is_empty))
                );
            }
        }

        let route_result = client
            .call_tool(
                CallToolRequestParams::new("vyane_route").with_arguments(
                    serde_json::json!({
                        "task": TASK_CANARY,
                        "tier": "economy",
                        "tags": [TAG_CANARY],
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ),
            )
            .await?;
        assert_eq!(route_result.is_error, Some(false));
        let route_wire = serde_json::to_string(&route_result)?;
        let route_payload = result_payload(route_result);
        assert_eq!(route_payload["profile"], "safe-profile");
        assert_eq!(route_payload["provider"], "safe-provider");
        assert_eq!(route_payload["tier"], "economy");
        for canary in [
            PATH_CANARY,
            URL_CANARY,
            ENV_CANARY,
            SECRET_CANARY,
            TASK_CANARY,
            TAG_CANARY,
        ] {
            assert!(!route_wire.contains(canary), "route leaked {canary}");
        }

        let check_result = client
            .call_tool(CallToolRequestParams::new("vyane_check").with_arguments(JsonObject::new()))
            .await?;
        assert_eq!(check_result.is_error, Some(false));
        let check_wire = serde_json::to_string(&check_result)?;
        let check_payload = result_payload(check_result);
        assert_eq!(check_payload["status"], "partial");
        assert_eq!(check_payload["scope"], "static_config_only");
        for name in ["bad-codex", "bad-custom"] {
            let profile = check_payload["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .find(|profile| profile["name"] == name)
                .unwrap();
            assert_eq!(profile["status"], "unresolvable");
            assert_eq!(profile["issue"]["code"], "target_unsupported");
        }
        for canary in [PATH_CANARY, URL_CANARY, ENV_CANARY, SECRET_CANARY] {
            assert!(!check_wire.contains(canary), "check leaked {canary}");
        }

        let invalid_calls = [
            ("vyane_history", serde_json::json!({ "limit": TYPE_CANARY })),
            (
                "vyane_dispatch",
                serde_json::json!({
                    "task": "hello",
                    "target": "default",
                    (FIELD_CANARY): true,
                }),
            ),
            (
                "vyane_sessions",
                serde_json::json!({ (FIELD_CANARY): TYPE_CANARY }),
            ),
            (
                "vyane_route",
                serde_json::json!({
                    "task": "hello",
                    (FIELD_CANARY): TYPE_CANARY,
                }),
            ),
            (
                "vyane_check",
                serde_json::json!({ (FIELD_CANARY): TYPE_CANARY }),
            ),
        ];
        for (name, arguments) in invalid_calls {
            let result = client
                .call_tool(
                    CallToolRequestParams::new(name.to_string())
                        .with_arguments(arguments.as_object().expect("object").clone()),
                )
                .await?;
            assert_eq!(result.is_error, Some(false));
            let wire = serde_json::to_string(&result)?;
            assert!(!wire.contains(TYPE_CANARY));
            assert!(!wire.contains(FIELD_CANARY));
            assert_eq!(
                result_payload(result),
                serde_json::json!({
                    "status": "error",
                    "error": {
                        "code": "invalid_argument",
                        "message": "arguments do not match the tool schema",
                    }
                })
            );
        }

        let semantic_inputs = [
            serde_json::json!({
                "task": TASK_CANARY,
                "tier": TYPE_CANARY,
            }),
            serde_json::json!({
                "task": TASK_CANARY,
                "changed_files": vyane_service::ROUTE_PREVIEW_MAX_SIGNAL + 1,
            }),
            serde_json::json!({
                "task": TASK_CANARY,
                "tags": vec![TAG_CANARY; vyane_service::ROUTE_PREVIEW_MAX_LIST_ITEMS + 1],
            }),
            serde_json::json!({
                "task": TASK_CANARY,
                "candidates": [TYPE_CANARY],
            }),
            serde_json::json!({
                "task": format!(
                    "{TASK_CANARY}{}",
                    "x".repeat(vyane_service::ROUTE_PREVIEW_MAX_TASK_BYTES)
                ),
            }),
            serde_json::json!({
                "task": format!("{TASK_CANARY}\0"),
            }),
            serde_json::json!({
                "task": TASK_CANARY,
                "stage": format!("review\n{TYPE_CANARY}"),
            }),
        ];
        for arguments in semantic_inputs {
            let semantic_error = client
                .call_tool(
                    CallToolRequestParams::new("vyane_route")
                        .with_arguments(arguments.as_object().unwrap().clone()),
                )
                .await?;
            let semantic_wire = serde_json::to_string(&semantic_error)?;
            assert!(!semantic_wire.contains(TASK_CANARY));
            assert!(!semantic_wire.contains(TYPE_CANARY));
            assert!(!semantic_wire.contains(TAG_CANARY));
            assert_eq!(
                result_payload(semantic_error),
                serde_json::json!({
                    "status": "error",
                    "error": {
                        "code": "invalid_argument",
                        "message": "request contains an invalid argument",
                    }
                })
            );
        }

        assert!(
            observer
                .history(HistoryFilter {
                    limit: Some(1),
                    ..Default::default()
                })
                .await?
                .is_empty(),
            "diagnostic tools must not append run records"
        );
        assert!(
            observer.sessions().await?.is_empty(),
            "diagnostic tools must not create or update sessions"
        );

        client.cancel().await?;
        server_handle.await??;
        std::fs::remove_dir_all(test_root)?;
        Ok(())
    }

    fn result_payload(result: CallToolResult) -> serde_json::Value {
        let wire = serde_json::to_value(result).unwrap();
        let text = wire["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn mcp_workflow_closed_enum_tokens_match_serde_snake_case() {
        assert_eq!(WorkflowState::TimedOut.as_str(), "timed_out");
        assert_eq!(WorkflowState::Interrupted.to_string(), "interrupted");
        assert_eq!(WorkflowState::Cancelling.as_str(), "cancelling");
        assert_eq!(
            WorkflowFailureCode::DispatchFailed.as_str(),
            "dispatch_failed"
        );
        assert_eq!(
            WorkflowFailureCode::ControlUnavailable.to_string(),
            "control_unavailable"
        );
        assert_eq!(WorkflowFailureCode::LeaseExpired.as_str(), "lease_expired");
        assert_eq!(WorkflowFailureCode::WorkerLost.to_string(), "worker_lost");
    }

    #[test]
    fn workflow_control_error_kind_tokens_are_snake_case() {
        assert_eq!(
            WorkflowControlError::InvalidRequest.as_str(),
            "invalid_request"
        );
        assert_eq!(WorkflowControlError::NotFound.as_str(), "not_found");
        assert_eq!(WorkflowControlError::Conflict.as_str(), "conflict");
        assert_eq!(WorkflowControlError::Unavailable.as_str(), "unavailable");
        assert_eq!(
            WorkflowControlError::OutcomeUnknown.as_str(),
            "outcome_unknown"
        );
        assert_eq!(WorkflowControlError::Internal.as_str(), "internal");
    }

    #[test]
    fn roundtable_detail_fits_and_oversized_transcript_becomes_a_completed_receipt() {
        use vyane_service::{ParticipantRunStatus, RoundtableStance, TurnRecord};

        let participant = ParticipantStatus {
            id: "ada".into(),
            provider: "local".into(),
            model: "model-a".into(),
            role: "participant".into(),
            status: ParticipantRunStatus::Completed,
            ballots: 1,
            failed_turns: 0,
            last_fault: None,
        };
        let turn = TurnRecord {
            participant: "ada".into(),
            round: 1,
            stance: RoundtableStance::Support,
            reason: "ship it".into(),
            fault: None,
        };
        let detailed = RoundtableOutcome {
            snapshot_json: r#"{"verdict":"consensus"}"#.into(),
            transcript: vec![RoundTranscript {
                round: 1,
                turns: vec![turn],
            }],
            consensus_state: RoundtableConsensusState::Consensus,
            participants: vec![participant],
        };
        let detailed_text = tool_text(roundtable_success_json(&detailed));
        let detailed_payload: serde_json::Value = serde_json::from_str(&detailed_text).unwrap();
        assert_eq!(detailed_payload["operation_status"], "completed");
        assert_eq!(detailed_payload["consensus_state"], "consensus");
        assert_eq!(detailed_payload["detail_omitted"], false);
        assert_eq!(
            detailed_payload["transcript"][0]["turns"][0]["reason"],
            "ship it"
        );
        assert!(detailed_payload.get("topic").is_none());

        let mut oversized = detailed;
        oversized.transcript[0].turns[0].reason = "CANARY_TRANSCRIPT_SECRET".into();
        oversized.snapshot_json = format!("\"{}\"", "x".repeat(MAX_TOOL_OUTPUT_BYTES));
        let receipt_text = tool_text(roundtable_success_json(&oversized));
        let receipt: serde_json::Value = serde_json::from_str(&receipt_text).unwrap();
        assert_eq!(receipt["operation_status"], "completed");
        assert_eq!(receipt["consensus_state"], "consensus");
        assert_eq!(receipt["rounds"], 1);
        assert_eq!(receipt["participant_count"], 1);
        assert_eq!(receipt["detail_omitted"], true);
        assert!(receipt.get("transcript").is_none());
        assert!(receipt.get("snapshot").is_none());
        assert!(!receipt_text.contains("CANARY_TRANSCRIPT_SECRET"));
        assert!(!receipt_text.contains(&"x".repeat(32)));
        assert!(receipt_text.len() < MAX_TOOL_OUTPUT_BYTES);
    }

    fn tool_text(result: CallToolResult) -> String {
        let wire = serde_json::to_value(result).unwrap();
        wire["content"][0]["text"].as_str().unwrap().to_owned()
    }
}
