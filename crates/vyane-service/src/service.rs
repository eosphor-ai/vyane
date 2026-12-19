//! The high-level service facade.
//!
//! [`VyaneService`] composes loaded config, the assembled runtime, selector
//! resolution, safe diagnostics, and owner-local query/control projections.
//! Execution front-ends share dispatch/broadcast semantics; generic REST/MCP
//! boundaries use allowlisted run/session views, while source-compatible local
//! embedding methods can still read the richer durable records explicitly.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use serde::Serialize;
use vyane_broker::ResidentBrokerSupervisor;
use vyane_config::{ResolvedConfig, SecretBroker, SecretMaterial};
use vyane_core::{
    AdapterTransport, Attempt, AttemptOutcome, BoundTarget, CancellationToken, Effort,
    EffortSupport, EnvPolicy, ErrorKind, GenParams, Harness, HarnessJob, HarnessKind,
    HarnessLifecycleReporter, HarnessSpawnAuthority, HarnessStreamEvent, ModelId,
    NativeSessionState, NativeSessionTransition, Protocol, ProviderId, RunQuery, RunRecord,
    RunStatus, Sandbox, SessionRef, SessionSnapshot, Target, TaskSpec, Usage, VyaneError,
    assert_resume_handle, estimate_configured_cost,
};
use vyane_kernel::{
    DispatchOutcome, DispatchPersistence, PersistenceStep, PreparedDispatch, StreamDispatchEvent,
    task_digest,
};
use vyane_ledger::{
    EventLog, EventRecord, FeedbackQuery, FeedbackRecord, FeedbackSource, JsonlFeedbackStore,
    Rating,
};

use crate::HistoryStats;
use crate::agent::AgentProjectionComponents;
use crate::config::{LoadedConfig, Runtime, StoragePaths, load_config};
use crate::diagnostics::{
    ConfigCheckReport, RoutePreview, RoutePreviewParams, SandboxCapabilityReport, ServiceSelfCheck,
    check_config, route_preview, sandbox_capability_report, service_self_check,
};
use crate::dispatch_event::read_terminal_dispatch_events;
use crate::factory::AssemblerFactory;
use crate::message::MessageComponents;
use crate::outcomes::{
    FeedbackList, FeedbackView, OutcomeDimension, OutcomeReport, summarize_outcomes,
    validate_outcome_group_by,
};
use crate::owner::OwnerContext;
use crate::routing::{DispatchPlan, plan_dispatch};
use crate::rules::{ServiceRules, ServiceRulesConfig};
use crate::secret_hook::{RunCredentialOffer, RunSecretError, RunSecretLease, SecretBrokerHook};
use crate::selector::{RequestTargetOverrides, resolve_target_chain, split_targets};
use crate::task::{build_task_spec, validate_user_routing_labels};

pub const RUN_VIEW_SCHEMA: u32 = 1;
pub const SESSION_VIEW_SCHEMA: u32 = 1;

/// Unified pre-dispatch adjudication result for effective sandbox inheritance,
/// monotonic sandbox ceilings, single-leg capability prechecks, and multi-leg
/// explicit-only harness rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdjudicatedDispatchPlan {
    pub effective_sandbox: Sandbox,
    pub admit_explicit: bool,
    pub has_explicit_only: bool,
}

impl AdjudicatedDispatchPlan {
    /// Fail closed with [`ErrorKind::Unsupported`] when the resolved chain
    /// names an explicit-only harness without explicit admission.
    pub fn require_explicit_admitted(self) -> vyane_core::Result<()> {
        if !self.admit_explicit && self.has_explicit_only {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                crate::factory::EXPLICIT_ONLY_HARNESS_MESSAGE,
            ));
        }
        Ok(())
    }

    /// True when the caller must route through [`crate::factory::ExplicitAssemblerFactory`].
    #[must_use]
    pub const fn uses_explicit_assembler(self) -> bool {
        self.admit_explicit && self.has_explicit_only
    }
}

/// Single source of truth for effective sandbox inheritance (`CP-PF-5`),
/// monotonic sandbox ceilings (`Managed Ceiling ∩ [harness_permissions].max_sandbox
/// ∩ profile_effective_ceiling ∩ HarnessCapabilities`, `MUST-2`), and
/// explicit-only multi-leg failover rejection across CLI foreground, CLI
/// `--detach` (both parent precheck and worker re-verification), MCP, and REST.
pub fn adjudicate_dispatch_plan(
    loaded: &LoadedConfig,
    plan: &DispatchPlan,
    requested_sandbox: Option<Sandbox>,
    caller_allows_explicit: bool,
    task: &mut TaskSpec,
) -> vyane_core::Result<AdjudicatedDispatchPlan> {
    let effective = requested_sandbox
        .or(plan.profile_default_sandbox)
        .unwrap_or(Sandbox::ReadOnly);
    task.sandbox = effective;

    let admit_explicit = caller_allows_explicit || plan.profile_admits_explicit_harness;
    let has_explicit_only = plan.chain.iter().any(|bound| {
        bound
            .target
            .harness
            .as_ref()
            .is_some_and(HarnessKind::is_explicit_only)
    });

    let has_cli_leg = plan
        .chain
        .iter()
        .any(|target| target.transport == AdapterTransport::CliWrap);
    if has_cli_leg && !effective.is_within(loaded.harness_sandbox_ceiling()) {
        return Err(VyaneError::new(
            ErrorKind::Config,
            "requested CLI-harness sandbox exceeds configured maximum",
        ));
    }
    if let Some(profile_ceiling) = plan.profile_max_sandbox
        && !effective.is_within(profile_ceiling)
    {
        return Err(VyaneError::new(
            ErrorKind::Config,
            format!(
                "requested sandbox `{effective}` exceeds profile max_sandbox `{profile_ceiling}`"
            ),
        ));
    }
    // Defer `agy` sandbox rejection to kernel `Dispatcher::prepare` capability
    // admission so chat-only `agy` surfaces structured capability diagnostics
    // (`local_editing_unavailable` / `workdir_pinning_unavailable`) before spawn.
    if plan.chain.len() == 1
        && let Some(kind) = plan.chain[0].target.harness.as_ref()
        && kind.is_known_cli()
        && (!kind.is_explicit_only() || admit_explicit)
        && kind.as_str() != "agy"
        && !kind.capabilities().supports_sandbox(effective)
    {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            format!("harness `{kind}` does not support `{effective}` sandbox"),
        ));
    }
    if admit_explicit && has_explicit_only && plan.chain.len() != 1 {
        return Err(VyaneError::new(
            ErrorKind::Unsupported,
            "explicit-only harnesses cannot be used inside a multi-leg failover chain",
        ));
    }
    Ok(AdjudicatedDispatchPlan {
        effective_sandbox: effective,
        admit_explicit,
        has_explicit_only,
    })
}

/// Resolve one broadcast target selector and enforce monotonic sandbox ceilings
/// (`Managed Ceiling ∩ [harness_permissions].max_sandbox ∩ profile_effective_ceiling
/// ∩ HarnessCapabilities`) against `task.sandbox` via [`adjudicate_dispatch_plan`].
///
/// Broadcast never admits `explicit-only` harnesses (`profile_admits_explicit_harness`
/// is forced to `false`). Returns `Ok(Ok(chain))` when resolution and ceiling
/// adjudication succeed, `Ok(Err(resolve_err))` when target lookup/resolution
/// itself failed, or `Err(ceiling_err)` when `task.sandbox` exceeds any configured
/// sandbox ceiling or capability constraint (aborting the entire broadcast
/// fail-closed before any target runs).
pub fn resolve_and_adjudicate_broadcast_target(
    loaded: &LoadedConfig,
    raw_target: &str,
    task: &TaskSpec,
    effort: Option<Effort>,
) -> Result<std::result::Result<Vec<BoundTarget>, anyhow::Error>> {
    let mut resolved = match crate::selector::resolve_dispatch_chain_with_origin(
        loaded,
        raw_target,
        &RequestTargetOverrides::default(),
        crate::selector::DispatchCallerOrigin::RemoteBoundary,
    ) {
        Ok(resolved) => resolved,
        Err(resolve_err) => return Ok(Err(resolve_err)),
    };
    if let Some(effort) = effort {
        crate::routing::override_chain_effort(&mut resolved.chain, effort);
    }
    let target_plan = DispatchPlan {
        selector: resolved.selector,
        chain: resolved.chain,
        route: None,
        profile_default_sandbox: resolved.profile_default_sandbox,
        profile_max_sandbox: resolved.profile_max_sandbox,
        profile_admits_explicit_harness: false,
    };
    let mut scratch_task = task.clone();
    adjudicate_dispatch_plan(
        loaded,
        &target_plan,
        Some(task.sandbox),
        false,
        &mut scratch_task,
    )?;
    Ok(Ok(target_plan.chain))
}

/// Resolve one workflow target selector and enforce monotonic sandbox ceilings
/// (`Managed Ceiling ∩ [harness_permissions].max_sandbox ∩ profile_effective_ceiling
/// ∩ HarnessCapabilities`) against `sandbox` via [`adjudicate_dispatch_plan`].
///
/// Workflow steps never admit `explicit-only` harnesses (`profile_admits_explicit_harness`
/// is forced to `false`).
pub fn adjudicate_workflow_target(
    loaded: &LoadedConfig,
    raw_target: &str,
    sandbox: Sandbox,
) -> vyane_core::Result<Vec<BoundTarget>> {
    let resolved = crate::selector::resolve_dispatch_chain_with_origin(
        loaded,
        raw_target,
        &RequestTargetOverrides::default(),
        crate::selector::DispatchCallerOrigin::RemoteBoundary,
    )
    .map_err(|err| match err.downcast::<VyaneError>() {
        Ok(vyane_err) => vyane_err,
        Err(other) => VyaneError::config(other.to_string()),
    })?;
    let target_plan = DispatchPlan {
        selector: resolved.selector,
        chain: resolved.chain,
        route: None,
        profile_default_sandbox: resolved.profile_default_sandbox,
        profile_max_sandbox: resolved.profile_max_sandbox,
        profile_admits_explicit_harness: false,
    };
    let mut scratch_task = TaskSpec::new("workflow target admission").with_sandbox(sandbox);
    adjudicate_dispatch_plan(
        loaded,
        &target_plan,
        Some(sandbox),
        false,
        &mut scratch_task,
    )?;
    Ok(target_plan.chain)
}

/// Parameters for a single-target dispatch. Maps 1:1 to the CLI's `DispatchArgs`
/// (minus CLI-specific flags like `--detach`/`--stream`/`--json`).
#[derive(Debug, Clone, Default)]
pub struct DispatchParams {
    pub task: String,
    /// Profile name or `provider/model` (may be empty when `harness` is provided).
    pub target: String,
    /// Optional per-request harness override (`"none"` or a CLI harness name).
    pub harness: Option<String>,
    /// Optional per-request model override.
    pub model: Option<String>,
    pub workdir: Option<PathBuf>,
    /// Optional explicit per-request sandbox (`None` inherits named profile's `sandbox`, else `Sandbox::ReadOnly`).
    pub sandbox: Option<Sandbox>,
    pub session: Option<String>,
    pub system: Option<String>,
    pub timeout_secs: Option<u64>,
    pub labels: Vec<String>,
    /// Explicit per-request effort that overrides the profile default. `None`
    /// keeps the profile (or route) effort. See
    /// [`crate::plan_dispatch_with_effort`] for when it is refused up front.
    pub effort: Option<Effort>,
}

/// Parameters for direct streaming execution against one explicitly named CLI
/// harness (`claude-code`, `codex-cli`, `codex-app-server`, `cursor-cli`,
/// `grok-build`, `kimi-code`, `codebuddy`, `opencode`, or `agy`).
///
/// Explicit harness dispatch bypasses automatic routing pools and failover
/// chains without altering `auto` routing safety boundaries.
#[derive(Debug, Clone)]
pub struct HarnessStreamParams {
    pub harness: HarnessKind,
    pub task: String,
    /// Optional model id override passed to the harness. `None` or empty lets
    /// the harness choose its own default.
    pub model: Option<String>,
    pub workdir: Option<PathBuf>,
    pub sandbox: Sandbox,
    /// Optional native session id returned by an earlier turn on the same
    /// harness.
    pub resume: Option<String>,
    pub system: Option<String>,
    pub effort: Option<Effort>,
    pub timeout_secs: Option<u64>,
    pub labels: Vec<String>,
}

/// Checkout lock taken for one opt-in dispatch.
///
/// [`ServiceDispatchOptions::default`] leaves the lock unset. Read-only runs
/// and a disabled lock still follow `vyane-ledger`'s own contract and do not
/// create lock files.
#[derive(Debug, Clone)]
pub struct ServiceDirectoryLockConfig {
    pub locks_dir: PathBuf,
    pub options: vyane_ledger::DirectoryLockOptions,
}

impl ServiceDirectoryLockConfig {
    /// Build a lock config from a caller-supplied locks directory.
    #[must_use]
    pub fn new(locks_dir: impl Into<PathBuf>, options: vyane_ledger::DirectoryLockOptions) -> Self {
        Self {
            locks_dir: locks_dir.into(),
            options,
        }
    }
}

/// Opt-in controls for [`VyaneService::dispatch_with_options`].
///
/// The default matches [`VyaneService::dispatch`]: no checkout lock, no audit
/// file, no same-target retry, no supervision monitor, no pre-dispatch
/// security scan or usage policy, and explicit-only harnesses stay on the
/// default assembler.
#[derive(Debug, Clone, Default)]
pub struct ServiceDispatchOptions {
    pub execution: vyane_kernel::DispatchExecutionOptions,
    pub directory_lock: Option<ServiceDirectoryLockConfig>,
    pub audit_path: Option<PathBuf>,
    /// Admit one explicit non-`auto` target through
    /// [`crate::AssemblerFactory::make_explicit`].
    ///
    /// `auto` and any multi-leg chain that contains an explicit-only harness
    /// are rejected before a lock or a spawn. Automatic routing, failover, and
    /// broadcast never consult this flag.
    pub allow_explicit_harnesses: bool,
    /// Opt-in prompt and system-prompt scan. `None` leaves scanning off unless
    /// [`vyane_config::Policy::security`] is set on `policy`.
    ///
    /// A `block` finding fails closed before a checkout lock or a spawn. The
    /// error names categories and patterns only.
    pub security: Option<vyane_config::SecurityPolicyConfig>,
    /// Opt-in usage policy checked against every failover leg before a checkout
    /// lock or a spawn. `None` skips the check.
    pub policy: Option<vyane_config::Policy>,
}

/// One side-effect-free, fresh CLI-harness dispatch frozen for an immediate
/// authorized execution. The resolved chain is retained alongside the exact
/// kernel plan so trusted hosts can compare private submission evidence
/// without planning twice.
pub struct PreparedHarnessDispatch {
    task: TaskSpec,
    resolved_chain: Vec<BoundTarget>,
    prepared: PreparedDispatch,
    explicit_dispatcher: Option<vyane_kernel::Dispatcher>,
}

impl PreparedHarnessDispatch {
    #[must_use]
    pub fn resolved_chain(&self) -> &[BoundTarget] {
        &self.resolved_chain
    }

    #[must_use]
    pub fn capability_snapshot(&self) -> &vyane_kernel::CapabilityPlanSnapshot {
        self.prepared.capability_snapshot()
    }
}

impl std::fmt::Debug for PreparedHarnessDispatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PreparedHarnessDispatch")
            .field("targets", &self.resolved_chain.len())
            .finish_non_exhaustive()
    }
}

/// Parameters for a multi-target broadcast.
#[derive(Debug, Clone)]
pub struct BroadcastParams {
    pub task: String,
    /// Raw comma-separated list; each element is a profile or `provider/model`.
    pub targets: String,
    pub workdir: Option<PathBuf>,
    pub sandbox: Sandbox,
    pub system: Option<String>,
    pub timeout_secs: Option<u64>,
    pub labels: Vec<String>,
    /// Explicit per-request effort applied to every leg of every target. It
    /// is not checked up front; kernel admission decides per leg (see
    /// [`crate::override_chain_effort`]).
    pub effort: Option<Effort>,
}

/// Read-only history filter.
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    pub limit: Option<usize>,
    pub status: Option<RunStatus>,
    pub provider: Option<String>,
    /// Inclusive lower bound on run start time; applied before the limit.
    pub since: Option<DateTime<Utc>>,
    /// Inclusive upper bound on run start time; applied before the limit.
    pub until: Option<DateTime<Utc>>,
}

/// One resolved target + its raw selector, returned by [`VyaneService::resolve`].
/// Kept as a pair so the broadcast path can label output rows by selector.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub selector: String,
    pub chain: Vec<BoundTarget>,
}

/// Message-free outcome for one public run attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
#[non_exhaustive]
pub enum RunAttemptOutcomeView {
    Ok,
    Err {
        kind: ErrorKind,
        message: &'static str,
        failed_over: bool,
    },
}

impl RunAttemptOutcomeView {
    /// Stable snake_case *kind* token; error kind/message/failed_over stay out.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Err { .. } => "err",
        }
    }
}

/// Allowlisted attempt metadata. Provider/harness error text is intentionally
/// omitted because it may contain endpoints, local paths, or response bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RunAttemptView {
    pub target: Target,
    pub transport: AdapterTransport,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub outcome: RunAttemptOutcomeView,
}

/// Redacted run record for generic REST and MCP boundaries.
///
/// The durable ledger remains richer. This projection excludes owner,
/// prompt preview, workdir, free-form labels, raw attempt messages, terminal
/// error text, task digest, and the caller-chosen session id.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct RunView {
    pub view_schema: u32,
    pub run_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// Compatibility placeholder for clients that deserialize the historical
    /// `RunRecord` shape. The durable prompt digest is never exposed here.
    pub task_digest: &'static str,
    pub sandbox: Sandbox,
    pub target: Target,
    pub transport: AdapterTransport,
    pub attempts: Vec<RunAttemptView>,
    pub status: RunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    pub session_attached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_chars: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_error_kind: Option<ErrorKind>,
}

impl From<RunRecord> for RunView {
    fn from(record: RunRecord) -> Self {
        let mut last_attempt_error_kind = None;
        let attempts = record
            .attempts
            .into_iter()
            .map(|attempt| {
                let outcome = match attempt.outcome {
                    AttemptOutcome::Ok => RunAttemptOutcomeView::Ok,
                    AttemptOutcome::Err {
                        kind, failed_over, ..
                    } => {
                        last_attempt_error_kind = Some(kind);
                        RunAttemptOutcomeView::Err {
                            kind,
                            message: "attempt failed",
                            failed_over,
                        }
                    }
                };
                RunAttemptView {
                    target: attempt.target,
                    transport: attempt.transport,
                    started_at: attempt.started_at,
                    duration_ms: attempt.duration_ms,
                    outcome,
                }
            })
            .collect();
        let terminal_error_kind = match record.status {
            RunStatus::Success => None,
            RunStatus::Timeout => Some(last_attempt_error_kind.unwrap_or(ErrorKind::Timeout)),
            RunStatus::Cancelled => Some(last_attempt_error_kind.unwrap_or(ErrorKind::Cancelled)),
            RunStatus::Error | RunStatus::Interrupted => {
                Some(last_attempt_error_kind.unwrap_or(ErrorKind::Other))
            }
        };
        Self {
            view_schema: RUN_VIEW_SCHEMA,
            run_id: record.run_id,
            started_at: record.started_at,
            finished_at: record.finished_at,
            task_digest: "redacted",
            sandbox: record.sandbox,
            target: record.target,
            transport: record.transport,
            attempts,
            status: record.status,
            usage: record.usage,
            cost_usd: record.cost_usd,
            session_attached: record.session_id.is_some(),
            output_chars: record.output_chars,
            terminal_error_kind,
        }
    }
}

/// Allowlisted native-session state exposed by read-only front-ends.
///
/// The actual binding contains a runtime-native id, canonical workdir identity,
/// and scope digests. Those fields are execution authority and must not cross a
/// generic CLI, REST, or MCP listing boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SessionNativeState {
    Absent,
    LegacyUnbound,
    Bound,
    /// Forward-compatible projection for a state introduced by a newer core.
    Unknown,
}

impl SessionNativeState {
    /// Stable snake_case token matching the serde rename for this native state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::LegacyUnbound => "legacy_unbound",
            Self::Bound => "bound",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for SessionNativeState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Redacted, owner-scoped view of one persisted continuity session.
///
/// This deliberately omits the owner, transcript bodies, native runtime id,
/// canonical workdir, object identity, and endpoint/account/runtime digests.
/// Native resume is currently disabled even for a domain-bound session; the
/// explicit flag prevents callers from treating `bound` as authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SessionView {
    pub view_schema: u32,
    pub session_id: String,
    pub target: Target,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub run_count: u64,
    pub transcript_messages: u64,
    pub session_revision: u64,
    pub native_state: SessionNativeState,
    pub native_resume_available: bool,
}

impl From<SessionSnapshot> for SessionView {
    fn from(snapshot: SessionSnapshot) -> Self {
        let native_state = match snapshot.native_session {
            NativeSessionState::Absent => SessionNativeState::Absent,
            NativeSessionState::LegacyUnbound { .. } => SessionNativeState::LegacyUnbound,
            NativeSessionState::Bound { .. } => SessionNativeState::Bound,
            _ => SessionNativeState::Unknown,
        };
        let transcript_messages =
            u64::try_from(snapshot.record.transcript.len()).unwrap_or(u64::MAX);
        Self {
            view_schema: SESSION_VIEW_SCHEMA,
            session_id: snapshot.record.session_id,
            target: snapshot.record.target,
            created_at: snapshot.record.created_at,
            updated_at: snapshot.record.updated_at,
            run_count: snapshot.record.run_count,
            transcript_messages,
            session_revision: snapshot.session_revision,
            native_state,
            // A persisted domain is evidence, not execution permission. Keep
            // this false until an ActiveExecutionPermit consumer and exact
            // domain checks guard every native side effect.
            native_resume_available: false,
        }
    }
}

/// The shared service: holds a loaded config and a live runtime.
///
/// Clone-cheap (everything is behind an `Arc`). Legacy methods retain an
/// explicit trusted single-user `"local"` compatibility scope; authenticated
/// embedders freeze a resolved owner with [`Self::scope`]. Protocol-level
/// authentication and multi-user REST wiring remain separate concerns.
#[derive(Clone)]
pub struct VyaneService {
    routing: crate::ManagedRouting,
    loaded: Arc<LoadedConfig>,
    runtime: Arc<Runtime>,
    storage_paths: Arc<StoragePaths>,
    /// Opt-in rules manifest. `None` leaves task system prompts unchanged.
    rules: Option<Arc<ServiceRules>>,
    /// Opt-in single-use credential broker. Absent until
    /// [`Self::with_secret_broker`]. Dispatch and static diagnostics do not
    /// read it.
    secret_broker: Option<Arc<SecretBrokerHook>>,
}

/// Clone-cheap service facade with a durable owner frozen by value.
///
/// This is a service-layer authority boundary, not an HTTP authentication
/// implementation. Administrative cross-owner operations require a separate
/// typed capability and are intentionally outside this facade.
#[derive(Clone)]
pub struct OwnerScopedService {
    service: VyaneService,
    owner: Arc<str>,
    dispatcher: vyane_kernel::Dispatcher,
}

impl VyaneService {
    /// Load config from the default layers (or a single override path) and
    /// assemble the runtime against the resolved storage paths.
    pub fn load(config_override: Option<&std::path::Path>) -> Result<Self> {
        let loaded = load_config(config_override)?;
        Self::from_loaded(loaded)
    }

    /// Assemble from an already-loaded config.
    pub fn from_loaded(loaded: LoadedConfig) -> Result<Self> {
        let paths = StoragePaths::resolve()?;
        let mut service = Self::from_loaded_with_paths(loaded, paths)?;
        service.routing = crate::ManagedRouting::from_env();
        Ok(service)
    }

    /// Pin the operator's policy for an embedded service. Request payloads cannot set this.
    #[must_use]
    pub fn with_routing_policy(mut self, path: PathBuf) -> Self {
        self.routing = crate::ManagedRouting::new(path);
        self
    }

    /// Assemble from an already-loaded config and explicit storage paths.
    ///
    /// Keeping this constructor free of environment lookup makes service and
    /// REST tests hermetic, and lets an embedding application choose one data
    /// root without changing process-global state.
    pub fn from_loaded_with_paths(loaded: LoadedConfig, paths: StoragePaths) -> Result<Self> {
        let runtime = Runtime::new(loaded.config.clone(), paths.clone())?;
        Ok(Self {
            routing: crate::ManagedRouting::default(),
            loaded: Arc::new(loaded),
            runtime: Arc::new(runtime),
            storage_paths: Arc::new(paths),
            rules: None,
            secret_broker: None,
        })
    }

    /// Construct the local owner control surface without loading model,
    /// credential, or project configuration. Session inspection/reset depends
    /// only on the storage root and must remain usable when execution config is
    /// broken.
    pub fn from_local_storage(paths: StoragePaths) -> Result<Self> {
        Self::from_loaded_with_paths(
            LoadedConfig {
                config: ResolvedConfig::default(),
                files: Vec::new(),
                secrets: BTreeMap::new(),
            },
            paths,
        )
    }

    /// Expose the loaded config (front-ends that need provider/profile metadata,
    /// like `vyane check`, read from this).
    pub fn config(&self) -> &LoadedConfig {
        &self.loaded
    }

    /// Expose the assembled runtime (the CLI's detached-worker path and the
    /// streaming path still need direct access to the dispatcher/ledger).
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Clone this service onto an already-built runtime.
    ///
    /// Loaded config and storage paths stay put. Tests inject a mock
    /// [`vyane_kernel::ExecutorFactory`] by replacing the dispatcher here.
    /// Later [`Self::scope`] calls snapshot that dispatcher.
    #[must_use]
    pub fn with_runtime(&self, runtime: Runtime) -> Self {
        Self {
            routing: self.routing.clone(),
            loaded: Arc::clone(&self.loaded),
            runtime: Arc::new(runtime),
            storage_paths: Arc::clone(&self.storage_paths),
            rules: self.rules.clone(),
            secret_broker: self.secret_broker.clone(),
        }
    }

    /// Clone this service with a rules manifest loaded from `config`.
    ///
    /// The manifest is loaded and validated now and fails closed: a missing,
    /// invalid, or unsafe manifest is an error and the service is not
    /// returned. Every later dispatch and broadcast task gets the selected
    /// sections placed before its system prompt. Services built without this
    /// call never read a manifest. Later [`Self::scope`] calls inherit it.
    pub fn with_rules_manifest(&self, config: &ServiceRulesConfig) -> Result<Self> {
        let rules = ServiceRules::load(config)?;
        Ok(Self {
            routing: self.routing.clone(),
            loaded: Arc::clone(&self.loaded),
            runtime: Arc::clone(&self.runtime),
            storage_paths: Arc::clone(&self.storage_paths),
            rules: Some(Arc::new(rules)),
            secret_broker: self.secret_broker.clone(),
        })
    }

    /// Attach a single-use credential broker.
    ///
    /// Services that never call this keep `secret_broker` empty. Dispatch does
    /// not read the broker. [`Self::open_run_credential`] returns
    /// [`RunCredentialOffer::Disabled`] without copying secret bytes until a
    /// broker is attached. A later call replaces the previous broker; leases
    /// from the old one no longer resolve.
    #[must_use]
    pub fn with_secret_broker(&self, broker: SecretBroker) -> Self {
        Self {
            routing: self.routing.clone(),
            loaded: Arc::clone(&self.loaded),
            runtime: Arc::clone(&self.runtime),
            storage_paths: Arc::clone(&self.storage_paths),
            rules: self.rules.clone(),
            secret_broker: Some(Arc::new(SecretBrokerHook::new(broker))),
        }
    }

    /// Open one lease for the credential this target would use.
    ///
    /// With no broker attached, this returns [`RunCredentialOffer::Disabled`]
    /// and does not read secret bytes. With a broker, a provider
    /// `api_key_env` value is copied from the loaded secrets table (then the
    /// process environment). Endpoint auth is used only when the provider
    /// declares no key. The returned lease holds no secret bytes.
    pub fn open_run_credential(
        &self,
        bound: &BoundTarget,
        caller: &str,
    ) -> std::result::Result<RunCredentialOffer, RunSecretError> {
        let Some(hook) = &self.secret_broker else {
            return Ok(RunCredentialOffer::Disabled);
        };
        hook.open(&self.loaded, bound, caller)
    }

    /// Release a lease opened by [`Self::open_run_credential`].
    ///
    /// The broker returns the bytes once. A second call fails closed. Error
    /// text and tracing fields are fixed and do not include the secret.
    pub fn consume_run_credential(
        &self,
        lease: &RunSecretLease,
    ) -> std::result::Result<SecretMaterial, RunSecretError> {
        let Some(hook) = &self.secret_broker else {
            return Err(RunSecretError::Disabled);
        };
        hook.consume(lease)
    }

    /// Build the resident Codex app-server adapter for `bound`.
    ///
    /// This is the explicit constructor. The runtime's default factory does
    /// not select this adapter for automatic routing.
    pub fn make_codex_app_server(
        &self,
        bound: &BoundTarget,
    ) -> vyane_core::Result<vyane_kernel::Executor> {
        AssemblerFactory::new(self.loaded.config.clone()).make_codex_app_server(bound)
    }

    /// Static configuration check plus the host sandbox capability report.
    pub fn self_check(&self) -> Result<ServiceSelfCheck> {
        service_self_check(&self.loaded)
    }

    /// Path-free host sandbox backends from
    /// [`vyane_harness::detect_sandbox_capabilities`].
    #[must_use]
    pub fn sandbox_capabilities(&self) -> SandboxCapabilityReport {
        sandbox_capability_report()
    }

    /// Rules the configured manifest selects against `existing_system`.
    ///
    /// `Ok(None)` when no manifest was configured.
    pub fn resolved_rules(
        &self,
        existing_system: Option<&str>,
    ) -> Result<Option<vyane_config::ResolvedRules>> {
        self.rules
            .as_deref()
            .map(|rules| rules.resolve(existing_system))
            .transpose()
    }

    fn apply_rules(&self, task: &mut TaskSpec) -> Result<()> {
        match self.rules.as_deref() {
            Some(rules) => rules.apply(task),
            None => Ok(()),
        }
    }

    /// Paths backing this service instance.
    #[must_use]
    pub fn storage_paths(&self) -> &StoragePaths {
        &self.storage_paths
    }

    /// Open the opt-in goal read surface with one previously authenticated
    /// durable owner frozen into it.
    ///
    /// Ordinary service construction deliberately does not open or migrate the
    /// goal database. Protocol hosts must opt in after establishing their
    /// owner authority.
    pub fn goal_reader(
        &self,
        context: OwnerContext,
    ) -> std::result::Result<crate::GoalReadService, crate::GoalReadError> {
        crate::GoalReadService::open(self.storage_paths(), context.owner())
    }

    /// Open the opt-in goal observation mutation port with one previously
    /// authenticated durable owner frozen into it. Source identity is bound
    /// separately before any typed fact can be recorded.
    pub fn goal_observation_ingress(
        &self,
        context: OwnerContext,
    ) -> std::result::Result<crate::GoalObservationIngress, crate::GoalObservationIngressError>
    {
        crate::GoalObservationIngress::open(self.storage_paths(), context.owner()).inspect_err(
            |error| {
                // Kind-only construction diagnostic (WP-279/WP-280).
                tracing::warn!(
                    error = error.as_str(),
                    "goal observation ingress open failed"
                );
            },
        )
    }

    /// Assemble an opt-in, one-shot continuity runner from purpose-separated
    /// authenticated authority and explicitly supplied queue/execution ports.
    pub fn goal_continuity_runner(
        &self,
        authority: crate::GoalContinuityRunnerAuthority,
        queue: Option<Arc<dyn crate::GoalContinuityQueuePort>>,
        execute: Option<Arc<dyn crate::GoalContinuityExecutionPort>>,
        options: crate::GoalContinuityRunnerOptions,
    ) -> std::result::Result<crate::GoalContinuityRunner, crate::GoalContinuityRunnerError> {
        let crate::GoalContinuityRunnerAuthority {
            read,
            queue: queue_context,
            execute: execute_context,
        } = authority;
        let reader = self.goal_reader(read).map_err(|error| {
            // Surface the closed GoalReadError kind before collapsing to runner
            // Unavailable (WP-277/WP-278).
            tracing::warn!(
                goal_read = error.as_str(),
                "continuity runner could not open goal reader"
            );
            crate::GoalContinuityRunnerError::Unavailable
        })?;
        let reader = crate::goal_continuity_runner::BlockingGoalProjectionReader::new(
            reader,
            options.max_concurrency,
        )?;
        crate::GoalContinuityRunner::assemble(
            Arc::new(reader),
            queue_context,
            queue,
            execute_context,
            execute,
            options,
        )
    }

    /// Assemble the owner-bound resident broker/projector loops for a daemon.
    /// Component construction stays behind the service boundary so a
    /// frontend cannot accidentally derive a second owner or storage scope.
    pub fn resident_broker(&self, owner: impl Into<String>) -> Result<ResidentBrokerSupervisor> {
        let messages = MessageComponents::open(&self.storage_paths, owner)?;
        let agents = AgentProjectionComponents::open(
            &self.storage_paths,
            messages.broker().scope().owner(),
        )?;
        messages.resident_broker_default(&agents)
    }

    /// Freeze a previously authenticated owner authority into a service
    /// facade. The owner-bound dispatcher is constructed synchronously, before
    /// any returned async operation can be spawned or polled elsewhere.
    #[must_use]
    pub fn scope(&self, context: OwnerContext) -> OwnerScopedService {
        let owner = context.owner();
        let dispatcher = self
            .runtime
            .dispatcher
            .clone()
            .with_owner(owner.to_string());
        OwnerScopedService {
            service: self.clone(),
            owner,
            dispatcher,
        }
    }

    /// Resolve a selector into a failover chain without dispatching. Useful for
    /// config validation (`vyane check`) and dry-run API calls.
    pub fn resolve(&self, selector: &str) -> Result<ResolvedTarget> {
        let chain = resolve_target_chain(&self.loaded, selector)?;
        Ok(ResolvedTarget {
            selector: selector.to_string(),
            chain,
        })
    }

    /// Produce a deterministic, redacted route preview without dispatching,
    /// probing a provider, inspecting harness availability, or spawning.
    pub fn route_preview(&self, params: RoutePreviewParams) -> Result<RoutePreview> {
        route_preview(&self.loaded, params)
    }

    /// Inspect the already-loaded configuration using static resolution only.
    /// The returned allowlisted DTO contains no paths, endpoints, environment
    /// names, credential values, or raw resolver diagnostics.
    pub fn check_config(&self) -> Result<ConfigCheckReport> {
        check_config(&self.loaded)
    }

    /// Plan and validate side-effect-free dispatch admission under the default
    /// single-user `"local"` scope without writing durable metadata or spawning.
    pub fn plan_and_validate_dispatch_admission(
        &self,
        params: &DispatchParams,
    ) -> Result<(TaskSpec, DispatchPlan)> {
        self.scope(OwnerContext::single_user_local())
            .plan_and_validate_dispatch_admission(params)
    }

    /// Dispatch a single task to a resolved chain, producing one recorded run.
    ///
    /// The caller supplies the cancellation token so front-ends can wire their
    /// own cancellation (ctrl-c, HTTP shutdown, MCP transport close).
    pub async fn dispatch(
        &self,
        params: DispatchParams,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.scope(OwnerContext::single_user_local())
            .dispatch(params, cancel)
            .await
    }

    /// Dispatch one local task with opt-in execution controls.
    ///
    /// [`ServiceDispatchOptions::default`] matches [`Self::dispatch`].
    /// `security` and `policy` run only when set, and they reject the task
    /// before a checkout lock or a spawn.
    pub async fn dispatch_with_options(
        &self,
        params: DispatchParams,
        options: ServiceDispatchOptions,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.scope(OwnerContext::single_user_local())
            .dispatch_with_options(params, options, cancel)
            .await
    }

    /// Dispatch one local, fresh CLI-harness task under live spawn authority.
    ///
    /// Direct-HTTP targets and logical sessions are rejected before executor
    /// construction. Protocol hosts with authenticated owners must use the
    /// corresponding [`OwnerScopedService`] method.
    pub async fn dispatch_harness_authorized(
        &self,
        params: DispatchParams,
        spawn_authority: HarnessSpawnAuthority,
        lifecycle_reporter: HarnessLifecycleReporter,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.scope(OwnerContext::single_user_local())
            .dispatch_harness_authorized(params, spawn_authority, lifecycle_reporter, cancel)
            .await
    }

    /// Stream one local single-target dispatch.
    ///
    /// Authenticated protocol hosts must use the corresponding method on
    /// [`OwnerScopedService`] so they never obtain the runtime's default-local
    /// dispatcher.
    pub async fn dispatch_stream<F>(
        &self,
        params: DispatchParams,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<Option<DispatchOutcome>>
    where
        F: FnMut(StreamDispatchEvent) + Send,
    {
        self.scope(OwnerContext::single_user_local())
            .dispatch_stream(params, cancel, on_event)
            .await
    }

    /// Stream one local single-target dispatch, optionally forwarding a native
    /// harness session id to resume on turn 2+.
    pub async fn dispatch_stream_with_resume<F>(
        &self,
        params: DispatchParams,
        resume: Option<String>,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<Option<DispatchOutcome>>
    where
        F: FnMut(StreamDispatchEvent) + Send,
    {
        self.scope(OwnerContext::single_user_local())
            .dispatch_stream_with_resume(params, resume, cancel, on_event)
            .await
    }

    /// Stream one task directly against an explicitly chosen CLI harness
    /// (`claude-code`, `codex-cli`, `codex-app-server`, `cursor-cli`,
    /// `grok-build`, `kimi-code`, `codebuddy`, `opencode`, or `agy`).
    ///
    /// Automatic routing, failover, and broadcast pools are untouched.
    /// Adapters that do not implement incremental streaming (`opencode`,
    /// `codebuddy`, `agy`) fall back to one-shot [`Harness::run`] and emit
    /// their final text as a single [`HarnessStreamEvent::Delta`].
    pub async fn dispatch_harness_stream<F>(
        &self,
        params: HarnessStreamParams,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<DispatchOutcome>
    where
        F: FnMut(HarnessStreamEvent) + Send,
    {
        self.scope(OwnerContext::single_user_local())
            .dispatch_harness_stream(params, cancel, on_event)
            .await
    }

    async fn dispatch_stream_with<F>(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        owner: &str,
        params: DispatchParams,
        resume: Option<String>,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<Option<DispatchOutcome>>
    where
        F: FnMut(StreamDispatchEvent) + Send,
    {
        if params.session.is_some() {
            anyhow::bail!("streaming does not support sessions");
        }
        let selector = params.target.clone();
        let overrides = RequestTargetOverrides {
            harness: params.harness.clone(),
            model: params.model.clone(),
        };
        let requested_sandbox = params.sandbox;
        let effort = params.effort;
        let mut task = self.task_from_dispatch(params)?;
        task.native_resume = resume;
        validate_user_routing_labels(&task.labels)?;
        let plan = self.plan_request_with_overrides(&selector, &overrides, &mut task, effort)?;
        let verdict =
            adjudicate_dispatch_plan(&self.loaded, &plan, requested_sandbox, false, &mut task)?;
        verdict.require_explicit_admitted()?;
        let [bound] = plan.chain.as_slice() else {
            anyhow::bail!("streaming requires exactly one resolved target");
        };
        let explicit_dispatcher;
        let active_dispatcher = if verdict.uses_explicit_assembler() {
            explicit_dispatcher = self.explicit_dispatcher(owner)?;
            &explicit_dispatcher
        } else {
            dispatcher
        };
        active_dispatcher
            .dispatch_stream(&task, bound, cancel, on_event)
            .await
            .map_err(anyhow::Error::from)
    }

    async fn dispatch_harness_stream_with<F>(
        &self,
        owner: &str,
        params: HarnessStreamParams,
        adapter_override: Option<Arc<dyn Harness>>,
        cancel: CancellationToken,
        mut on_event: F,
    ) -> Result<DispatchOutcome>
    where
        F: FnMut(HarnessStreamEvent) + Send,
    {
        if !params.harness.is_known_cli() {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                format!("unsupported explicit CLI harness `{}`", params.harness),
            )
            .into());
        }

        let mut task = build_task_spec(
            params.task,
            params.workdir,
            params.sandbox,
            params.system,
            params.timeout_secs,
            params.labels,
        )?;
        validate_user_routing_labels(&task.labels)?;
        self.apply_rules(&mut task)?;

        let ceiling = self
            .loaded
            .config
            .harness_permission_ceilings
            .iter()
            .fold(Sandbox::Full, |current, entry| {
                current.restrict_with(entry.max_sandbox)
            });
        if !task.sandbox.is_within(ceiling) {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "requested CLI-harness sandbox exceeds configured maximum",
            )
            .into());
        }

        let caps = params.harness.capabilities();
        if !caps.supports_sandbox(task.sandbox) {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                format!(
                    "harness `{}` does not support `{}` sandbox",
                    params.harness, task.sandbox
                ),
            )
            .into());
        }
        // Same rule as kernel admission: a harness that maps no effort drops
        // the level with a warning; a level outside a non-empty set is refused.
        let mut effort = params.effort;
        if let Some(level) = effort {
            match params.harness.effort_support(level) {
                EffortSupport::Supported => {}
                EffortSupport::NotMapped => {
                    tracing::warn!("{}", params.harness.ignored_effort_message(level));
                    effort = None;
                }
                EffortSupport::UnsupportedLevel => {
                    return Err(VyaneError::new(
                        ErrorKind::Unsupported,
                        params.harness.unsupported_request_effort_message(level),
                    )
                    .into());
                }
            }
        }

        if let Some(handle) = params.resume.as_deref() {
            if handle.trim().is_empty() {
                return Err(VyaneError::config("native resume handle is empty").into());
            }
            if !caps.native_resume {
                return Err(VyaneError::new(
                    ErrorKind::Unsupported,
                    format!(
                        "harness `{}` does not support native resume",
                        params.harness
                    ),
                )
                .into());
            }
            match assert_resume_handle(handle, params.harness.as_str()) {
                Ok(trimmed) if trimmed == handle => {}
                Ok(_) => {
                    return Err(VyaneError::config(
                        "native resume handle must not have surrounding whitespace",
                    )
                    .into());
                }
                Err(error) => return Err(VyaneError::config(error.to_string()).into()),
            }
        }

        let (provider_name, protocol) = default_harness_target_meta(&params.harness);
        let model_id = ModelId::new(params.model.as_deref().unwrap_or("").trim());
        let target = Target {
            provider: ProviderId::new(provider_name),
            protocol,
            harness: Some(params.harness.clone()),
            model: model_id.clone(),
        };
        let started_at = Utc::now();
        let attempt_start = std::time::Instant::now();
        let run_id = uuid::Uuid::now_v7().to_string();

        if cancel.is_cancelled() {
            let err = VyaneError::cancelled();
            return Ok(self
                .record_explicit_harness_outcome(
                    owner,
                    &run_id,
                    started_at,
                    attempt_start,
                    &task,
                    target,
                    Err(&err),
                )
                .await);
        }

        let harness = match adapter_override {
            Some(adapter) => adapter,
            None => crate::factory::make_explicit_harness(&params.harness)?,
        };

        let prompt = match task.system.as_deref() {
            Some(system) => format!("{}\n\n## Additional instructions\n\n{system}", task.prompt),
            None => task.prompt.clone(),
        };
        let job = HarnessJob {
            prompt,
            model: model_id,
            protocol,
            endpoint: None,
            params: GenParams {
                effort,
                ..GenParams::default()
            },
            workdir: task.workdir.clone(),
            sandbox: task.sandbox,
            resume: params.resume.clone(),
            env: EnvPolicy::scrubbed(),
            timeout: task.timeout,
            harness_lifecycle_reporter: None,
        };

        let stream_result = {
            let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
            let harness_run = harness.run_stream(
                job.clone(),
                cancel.clone(),
                Box::new(move |event| {
                    let _ = event_tx.send(event);
                }),
            );
            tokio::pin!(harness_run);

            let mut channel_open = true;
            let outcome = loop {
                tokio::select! {
                    biased;
                    event = event_rx.recv(), if channel_open => {
                        match event {
                            Some(event) => on_event(event),
                            None => channel_open = false,
                        }
                    }
                    result = &mut harness_run => break result,
                }
            };
            while let Ok(event) = event_rx.try_recv() {
                on_event(event);
            }
            outcome
        };

        let run_result = match stream_result {
            Err(err) if err.kind == ErrorKind::Unsupported => {
                let fallback = harness.run(job, cancel).await;
                if let Ok(ref ok) = fallback
                    && !ok.text.is_empty()
                {
                    on_event(HarnessStreamEvent::Delta(ok.text.clone()));
                }
                fallback
            }
            other => other,
        };

        Ok(self
            .record_explicit_harness_outcome(
                owner,
                &run_id,
                started_at,
                attempt_start,
                &task,
                target,
                run_result.as_ref(),
            )
            .await)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_explicit_harness_outcome(
        &self,
        owner: &str,
        run_id: &str,
        started_at: DateTime<Utc>,
        attempt_start: std::time::Instant,
        task: &TaskSpec,
        target: Target,
        result: std::result::Result<&vyane_core::HarnessOutcome, &VyaneError>,
    ) -> DispatchOutcome {
        let finished_at = Utc::now();
        let duration_ms = attempt_start.elapsed().as_millis() as u64;
        let (status, usage, output, native_session_id, output_chars, error_msg, attempt_outcome) =
            match result {
                Ok(ok) => (
                    RunStatus::Success,
                    ok.usage,
                    Some(ok.text.clone()),
                    ok.native_session_id.clone(),
                    Some(ok.text.chars().count() as u64),
                    None,
                    AttemptOutcome::Ok,
                ),
                Err(err) => {
                    let status = match err.kind {
                        ErrorKind::Timeout => RunStatus::Timeout,
                        ErrorKind::Cancelled => RunStatus::Cancelled,
                        _ => RunStatus::Error,
                    };
                    (
                        status,
                        None,
                        None,
                        None,
                        None,
                        Some(err.to_string()),
                        AttemptOutcome::Err {
                            kind: err.kind,
                            message: err.to_string(),
                            failed_over: false,
                        },
                    )
                }
            };

        let cost_usd = estimate_configured_cost(
            self.loaded.config.model_rates.get(target.model.as_str()),
            usage.as_ref(),
        );
        let record = RunRecord {
            run_id: run_id.to_string(),
            owner: owner.to_string(),
            started_at,
            finished_at,
            task_digest: task_digest(&task.prompt),
            task_preview: None,
            workdir: task
                .workdir
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            sandbox: task.sandbox,
            target: target.clone(),
            transport: AdapterTransport::CliWrap,
            attempts: vec![Attempt {
                target,
                transport: AdapterTransport::CliWrap,
                started_at,
                duration_ms,
                outcome: attempt_outcome,
            }],
            status,
            usage,
            cost_usd,
            session_id: None,
            output_chars,
            error: error_msg,
            effective_model: None,
            labels: task.labels.clone(),
        };

        let ledger = match self.runtime.ledger.append(&record).await {
            Ok(()) => PersistenceStep::Saved,
            Err(error) => {
                tracing::warn!(
                    run_id = %record.run_id,
                    error = error.kind.as_str(),
                    "ledger append failed after explicit harness run completed"
                );
                PersistenceStep::Failed { kind: error.kind }
            }
        };

        DispatchOutcome {
            record,
            output,
            persistence: DispatchPersistence {
                ledger,
                session: PersistenceStep::NotRequested,
            },
            native_session_id,
        }
    }

    async fn dispatch_harness_authorized_with(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        owner: &str,
        params: DispatchParams,
        spawn_authority: HarnessSpawnAuthority,
        lifecycle_reporter: HarnessLifecycleReporter,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        let prepared = self.prepare_harness_dispatch_with(dispatcher, owner, params)?;
        self.execute_prepared_harness_authorized_with(
            dispatcher,
            prepared,
            spawn_authority,
            lifecycle_reporter,
            cancel,
        )
        .await
    }

    fn prepare_harness_dispatch_with(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        owner: &str,
        params: DispatchParams,
    ) -> Result<PreparedHarnessDispatch> {
        if params.session.is_some() {
            anyhow::bail!("authorized harness dispatch supports only fresh sessionless execution");
        }
        let selector = params.target.clone();
        let overrides = RequestTargetOverrides {
            harness: params.harness.clone(),
            model: params.model.clone(),
        };
        let requested_sandbox = params.sandbox;
        let effort = params.effort;
        let mut task = self.task_from_dispatch(params)?;
        validate_user_routing_labels(&task.labels)?;
        let plan = self.plan_request_with_overrides(&selector, &overrides, &mut task, effort)?;
        let verdict =
            adjudicate_dispatch_plan(&self.loaded, &plan, requested_sandbox, false, &mut task)?;
        if plan
            .chain
            .iter()
            .any(|target| target.transport != AdapterTransport::CliWrap)
        {
            return Err(anyhow::Error::from(vyane_core::VyaneError::unsupported(
                "authorized harness dispatch supports only CLI harness targets",
            )));
        }
        verdict.require_explicit_admitted()?;
        let explicit_dispatcher = if verdict.uses_explicit_assembler() {
            Some(self.explicit_dispatcher(owner)?)
        } else {
            None
        };
        let active_dispatcher = explicit_dispatcher.as_ref().unwrap_or(dispatcher);
        let resolved_chain = plan.chain.clone();
        let prepared = active_dispatcher.prepare(&task, plan.chain)?;
        Ok(PreparedHarnessDispatch {
            task,
            resolved_chain,
            prepared,
            explicit_dispatcher,
        })
    }

    async fn execute_prepared_harness_authorized_with(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        prepared: PreparedHarnessDispatch,
        spawn_authority: HarnessSpawnAuthority,
        lifecycle_reporter: HarnessLifecycleReporter,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        let active_dispatcher = prepared.explicit_dispatcher.as_ref().unwrap_or(dispatcher);
        active_dispatcher
            .dispatch_prepared_harness_authorized(
                &prepared.task,
                prepared.prepared,
                spawn_authority,
                lifecycle_reporter,
                cancel,
            )
            .await
            .map_err(anyhow::Error::from)
    }

    /// Turn an explicit selector or `auto` into a concrete dispatch chain.
    /// Auto-routing also records the canonical decision fields as task labels
    /// so the ledger explains why a model was selected.
    pub fn plan_dispatch(&self, selector: &str, task: &mut TaskSpec) -> Result<DispatchPlan> {
        plan_dispatch(&self.loaded, selector, task)
    }

    /// [`Self::plan_dispatch`] with optional `--harness`/`-m` overrides and effort.
    fn plan_request_with_overrides(
        &self,
        selector: &str,
        overrides: &RequestTargetOverrides,
        task: &mut TaskSpec,
        effort: Option<Effort>,
    ) -> Result<DispatchPlan> {
        self.routing.plan(
            &self.loaded,
            selector,
            overrides,
            task,
            None,
            effort,
            crate::DispatchCallerOrigin::RemoteBoundary,
        )
    }

    /// Fan out one task across multiple targets concurrently.
    ///
    /// Each comma-separated target is resolved into its own chain, then all
    /// chains are dispatched under the kernel's concurrency semaphore. Results
    /// are returned in input order, paired with their raw selector.
    ///
    /// A target that fails to **resolve** (unknown profile, missing provider)
    /// becomes a per-target `Err` in the result vector — it does NOT abort the
    /// whole broadcast. This matches the kernel's own partial-failure contract
    /// for `Dispatcher::broadcast`: the good targets still run, the bad ones
    /// surface their resolution error in their slot. Caller-fault input errors
    /// (task-spec construction or target-list parsing) and any configured
    /// sandbox ceiling or single-leg harness capability violation on a resolved
    /// target abort the entire broadcast fail-closed before any target runs.
    pub async fn broadcast(
        &self,
        params: BroadcastParams,
        cancel: CancellationToken,
    ) -> Result<Vec<(String, anyhow::Result<DispatchOutcome>)>> {
        self.scope(OwnerContext::single_user_local())
            .broadcast(params, cancel)
            .await
    }

    async fn broadcast_with(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        params: BroadcastParams,
        cancel: CancellationToken,
    ) -> Result<Vec<(String, anyhow::Result<DispatchOutcome>)>> {
        let targets = split_targets(&params.targets)?;
        let effort = params.effort;
        let mut task = build_task_spec(
            params.task,
            params.workdir,
            params.sandbox,
            params.system,
            params.timeout_secs,
            params.labels,
        )?;
        validate_user_routing_labels(&task.labels)?;
        self.apply_rules(&mut task)?;

        // Resolve each target independently: a lookup/resolution failure on one
        // target is a per-target error, while any sandbox ceiling violation on a
        // resolved target aborts the entire broadcast fail-closed before spawn.
        let mut chains: Vec<Option<Vec<BoundTarget>>> = Vec::with_capacity(targets.len());
        let mut resolve_errors: Vec<Option<anyhow::Error>> = Vec::with_capacity(targets.len());
        for target in &targets {
            match resolve_and_adjudicate_broadcast_target(&self.loaded, target, &task, effort)? {
                Ok(chain) => {
                    chains.push(Some(chain));
                    resolve_errors.push(None);
                }
                Err(e) => {
                    chains.push(None);
                    resolve_errors.push(Some(e));
                }
            }
        }

        // Only dispatch the targets that resolved; pad the results to match the
        // full target list so zip alignment is preserved.
        let resolved_indices: Vec<usize> = chains
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.as_ref().map(|_| i))
            .collect();
        let resolved_chains: Vec<Vec<BoundTarget>> = chains.into_iter().flatten().collect();

        let dispatch_results = if resolved_chains.is_empty() {
            Vec::new()
        } else {
            dispatcher.broadcast(&task, resolved_chains, cancel).await
        };

        // Reassemble: resolved targets get their dispatch result, unresolved
        // targets get their resolution error — both in input order.
        let mut merged = Vec::with_capacity(targets.len());
        let mut dispatch_iter = dispatch_results.into_iter();
        for (i, selector) in targets.into_iter().enumerate() {
            if resolved_indices.contains(&i) {
                let result = dispatch_iter
                    .next()
                    .map(|r| r.map_err(anyhow::Error::from))
                    .unwrap_or_else(|| Err(anyhow::anyhow!("missing dispatch result")));
                merged.push((selector, result));
            } else {
                let err = resolve_errors[i]
                    .take()
                    .unwrap_or_else(|| anyhow::anyhow!("resolution failed"));
                merged.push((selector, Err(err)));
            }
        }

        Ok(merged)
    }

    /// Query the run ledger (read-only).
    pub async fn history(&self, filter: HistoryFilter) -> Result<Vec<RunRecord>> {
        self.scope(OwnerContext::single_user_local())
            .history(filter)
            .await
    }

    async fn history_with(&self, owner: &str, filter: HistoryFilter) -> Result<Vec<RunRecord>> {
        if filter
            .since
            .zip(filter.until)
            .is_some_and(|(since, until)| since > until)
        {
            bail!("since must not be later than until");
        }
        self.runtime
            .ledger
            .query(RunQuery {
                owner: Some(owner.to_string()),
                provider: filter.provider.map(ProviderId::new),
                status: filter.status,
                since: filter.since,
                until: filter.until,
                limit: filter.limit,
            })
            .await
            .context("query ledger")
    }

    /// Query the run ledger through the allowlisted projection used by generic
    /// protocol front-ends.
    pub async fn history_views(&self, filter: HistoryFilter) -> Result<Vec<RunView>> {
        self.scope(OwnerContext::single_user_local())
            .history_views(filter)
            .await
    }

    /// Count records matching the filter under the local owner scope.
    /// Protocol statistics queries use no list limit so every match is counted.
    pub async fn history_stats(&self, filter: HistoryFilter) -> Result<HistoryStats> {
        self.scope(OwnerContext::single_user_local())
            .history_stats(filter)
            .await
    }

    /// Record a 1–5 rating for one local run. See
    /// [`OwnerScopedService::record_feedback`].
    pub async fn record_feedback(
        &self,
        run_id: &str,
        rating: u8,
        source: Option<&str>,
    ) -> Result<FeedbackView> {
        self.scope(OwnerContext::single_user_local())
            .record_feedback(run_id, rating, source)
            .await
    }

    /// The most recently recorded local run id.
    pub async fn last_run_id(&self) -> Result<String> {
        self.scope(OwnerContext::single_user_local())
            .last_run_id()
            .await
    }

    /// List folded local ratings, most recent first.
    pub async fn feedback(
        &self,
        run_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<FeedbackList> {
        self.scope(OwnerContext::single_user_local())
            .feedback(run_id, limit)
            .await
    }

    /// Group local runs and report outcome statistics. Read-only.
    pub async fn outcomes(
        &self,
        filter: HistoryFilter,
        group_by: Vec<OutcomeDimension>,
        include_auto_ratings: bool,
    ) -> Result<OutcomeReport> {
        self.scope(OwnerContext::single_user_local())
            .outcomes(filter, group_by, include_auto_ratings)
            .await
    }

    /// Replay terminal dispatch events already stored for one local run.
    ///
    /// This reads the existing owner-scoped dispatch stream. It does not
    /// subscribe over the network or open a second queue.
    pub async fn terminal_dispatch_events(&self, run_id: &str) -> Result<Vec<EventRecord>> {
        self.scope(OwnerContext::single_user_local())
            .terminal_dispatch_events(run_id)
            .await
    }

    /// List legacy session records for source compatibility with local
    /// embedders. Generic protocol front-ends must use [`Self::session_views`].
    pub async fn sessions(&self) -> Result<Vec<vyane_core::SessionRecord>> {
        self.scope(OwnerContext::single_user_local())
            .sessions()
            .await
    }

    /// List saved sessions as redacted, revision-aware views.
    pub async fn session_views(&self) -> Result<Vec<SessionView>> {
        self.scope(OwnerContext::single_user_local())
            .session_views()
            .await
    }

    async fn session_views_with(&self, owner: &str) -> Result<Vec<SessionView>> {
        let snapshots = self
            .runtime
            .sessions
            .list_snapshots(owner)
            .await
            .context("list session snapshots")?;
        Ok(snapshots.into_iter().map(SessionView::from).collect())
    }

    /// Inspect one local session without exposing transcript or native binding
    /// authority. The read does not migrate legacy files, create locks, or
    /// repair permissions.
    pub async fn session(&self, session_id: &str) -> vyane_core::Result<Option<SessionView>> {
        self.scope(OwnerContext::single_user_local())
            .session(session_id)
            .await
    }

    async fn session_with(
        &self,
        owner: &str,
        session_id: &str,
    ) -> vyane_core::Result<Option<SessionView>> {
        Ok(self
            .runtime
            .sessions
            .inspect_snapshot(owner, session_id)
            .await?
            .map(SessionView::from))
    }

    /// Reset native continuity with an explicit compare-and-swap revision.
    ///
    /// This remains the only native-session mutation safe to expose while the
    /// trusted fresh-run producer and active-permit/native-domain consumers are
    /// unfinished. It never accepts owner, target, transcript, native id, or
    /// domain data from the caller, and the store fences it against a live
    /// session execution lease.
    pub async fn reset_native_session(
        &self,
        session_id: &str,
        expected_revision: u64,
    ) -> vyane_core::Result<SessionView> {
        self.scope(OwnerContext::single_user_local())
            .reset_native_session(session_id, expected_revision)
            .await
    }

    async fn reset_native_session_with(
        &self,
        owner: &str,
        session_id: &str,
        expected_revision: u64,
    ) -> vyane_core::Result<SessionView> {
        self.runtime
            .sessions
            .apply_native_transition(
                owner,
                session_id,
                &NativeSessionTransition::Reset { expected_revision },
            )
            .await
            .map(SessionView::from)
    }

    /// Build a TaskSpec from dispatch params (used by the detached-worker path,
    /// which needs the spec serialized to a job file before re-exec).
    pub fn task_from_dispatch(&self, params: DispatchParams) -> Result<TaskSpec> {
        let mut task = build_task_spec(
            params.task,
            params.workdir,
            params.sandbox.unwrap_or(Sandbox::ReadOnly),
            params.system,
            params.timeout_secs,
            params.labels,
        )?;
        if let Some(session) = params.session {
            task.session = Some(SessionRef::try_new(session)?);
        }
        self.apply_rules(&mut task)?;
        Ok(task)
    }

    /// Resolve effective sandbox (`request.or(profile_default).unwrap_or(ReadOnly)`)
    /// and enforce monotonic sandbox ceilings (`CP-PF-5`).
    pub fn apply_plan_sandbox_and_ceiling(
        &self,
        requested_sandbox: Option<Sandbox>,
        plan: &DispatchPlan,
        admit_explicit: bool,
        task: &mut TaskSpec,
    ) -> vyane_core::Result<()> {
        adjudicate_dispatch_plan(&self.loaded, plan, requested_sandbox, admit_explicit, task)
            .map(|_| ())
    }

    async fn dispatch_with_options_with(
        &self,
        dispatcher: &vyane_kernel::Dispatcher,
        owner: &str,
        params: DispatchParams,
        options: ServiceDispatchOptions,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        if options.allow_explicit_harnesses && params.target.trim().eq_ignore_ascii_case("auto") {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                "explicit-only harnesses cannot be enabled with target \"auto\"",
            )
            .into());
        }

        let selector = params.target.clone();
        let overrides = RequestTargetOverrides {
            harness: params.harness.clone(),
            model: params.model.clone(),
        };
        let requested_sandbox = params.sandbox;
        let effort = params.effort;
        let ServiceDispatchOptions {
            execution,
            directory_lock,
            audit_path,
            allow_explicit_harnesses,
            security,
            policy,
        } = options;
        let mut task = self.task_from_dispatch(params)?;
        validate_user_routing_labels(&task.labels)?;
        let plan = self.plan_request_with_overrides(&selector, &overrides, &mut task, effort)?;
        let verdict = adjudicate_dispatch_plan(
            &self.loaded,
            &plan,
            requested_sandbox,
            allow_explicit_harnesses,
            &mut task,
        )?;
        enforce_pre_dispatch_security(
            owner,
            &task,
            security.as_ref(),
            policy.as_ref(),
            audit_path.as_deref(),
        )?;
        if let Some(policy) = policy.as_ref() {
            enforce_pre_dispatch_policy(owner, &task, &plan.chain, policy, audit_path.as_deref())?;
        }

        let explicit_dispatcher;
        let dispatcher = if verdict.uses_explicit_assembler() {
            explicit_dispatcher = self.explicit_dispatcher(owner)?;
            &explicit_dispatcher
        } else {
            dispatcher
        };

        let primary_provider = directory_lock.as_ref().and_then(|_| {
            plan.chain
                .first()
                .map(|bound| bound.target.provider.as_str().to_owned())
        });
        let prepared = dispatcher
            .prepare(&task, plan.chain)
            .map_err(anyhow::Error::from)?;

        let directory_lock = if let Some(lock_cfg) = directory_lock {
            let workdir = match &task.workdir {
                Some(dir) => dir.clone(),
                None => std::env::current_dir()
                    .context("could not resolve current working directory for directory lock")?,
            };
            let mut lock_options = lock_cfg.options;
            if lock_options.provider.trim().is_empty()
                && let Some(provider) = primary_provider
            {
                lock_options.provider = provider;
            }
            Some(
                acquire_checkout_lock(lock_cfg.locks_dir, workdir, task.sandbox, lock_options)
                    .await?,
            )
        } else {
            None
        };

        let dispatch_result = dispatcher
            .dispatch_prepared_with_options(&task, prepared, execution, cancel)
            .await
            .map_err(anyhow::Error::from);
        drop(directory_lock);
        let outcome = dispatch_result?;
        if let Some(path) = audit_path.as_deref() {
            write_dispatch_audit(owner, path, &selector, &outcome);
        }
        Ok(outcome)
    }

    fn explicit_dispatcher(&self, owner: &str) -> Result<vyane_kernel::Dispatcher> {
        let config = self.loaded.config.clone();
        let ceiling = config
            .harness_permission_ceilings
            .iter()
            .fold(Sandbox::Full, |current, ceiling| {
                current.restrict_with(ceiling.max_sandbox)
            });
        let rates = config.model_rates.clone();
        let factory = Arc::new(crate::factory::ExplicitAssemblerFactory::new(config));
        Ok(vyane_kernel::Dispatcher::new(
            factory,
            Arc::clone(&self.runtime.ledger),
            Arc::clone(&self.runtime.sessions),
        )
        .with_harness_sandbox_ceiling(ceiling)
        .with_model_rates(rates)
        .with_owner(owner.to_owned()))
    }
}

fn enforce_pre_dispatch_security(
    owner: &str,
    task: &TaskSpec,
    security: Option<&vyane_config::SecurityPolicyConfig>,
    policy: Option<&vyane_config::Policy>,
    audit_path: Option<&Path>,
) -> Result<()> {
    let Some(security_cfg) = security.or_else(|| policy.and_then(|item| item.security.as_ref()))
    else {
        return Ok(());
    };

    let mut findings = vyane_config::security::scan_text(&task.prompt, security_cfg).findings;
    if let Some(sys) = task.system.as_deref() {
        findings.extend(vyane_config::security::scan_text(sys, security_cfg).findings);
    }
    let worst = findings
        .iter()
        .map(|finding| finding.severity)
        .max()
        .unwrap_or(vyane_config::ThreatLevel::LogOnly);
    let passed = worst != vyane_config::ThreatLevel::Block;
    if !findings.is_empty()
        && let Some(path) = audit_path
    {
        let event = vyane_ledger::SecurityAuditEvent {
            timestamp: Utc::now().to_rfc3339(),
            event: vyane_ledger::SECURITY_SCAN_EVENT.to_owned(),
            passed,
            action: worst.as_str().to_owned(),
            task_summary: String::new(),
            findings: findings
                .iter()
                .map(|finding| vyane_ledger::SecurityFindingRecord {
                    category: finding.category.as_str().to_owned(),
                    pattern_name: finding.pattern_name.clone(),
                    severity: finding.severity.as_str().to_owned(),
                    matched_text: finding.matched_text.clone(),
                })
                .collect(),
            owner_user_id: owner.to_owned(),
        };
        if vyane_ledger::audit::log_security_event(path, &event).is_err() {
            tracing::warn!("dispatch security audit log write failed");
        }
    }
    if !passed {
        let categories_joined = security_finding_labels(&findings);
        return Err(VyaneError::new(
            ErrorKind::Config,
            format!("dispatch blocked by security scan ({categories_joined})"),
        )
        .into());
    }
    Ok(())
}

fn security_finding_labels(findings: &[vyane_config::SecurityFinding]) -> String {
    let mut labels = Vec::new();
    for finding in findings {
        let label = format!("{}/{}", finding.category.as_str(), finding.pattern_name);
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(", ")
}

fn enforce_pre_dispatch_policy(
    owner: &str,
    task: &TaskSpec,
    chain: &[BoundTarget],
    policy: &vyane_config::Policy,
    audit_path: Option<&Path>,
) -> Result<()> {
    let (recent_hour_calls, recent_day_calls) = match audit_path {
        Some(path) if policy.max_calls_per_hour > 0 || policy.max_calls_per_day > 0 => {
            // One read of the audit file answers both windows.
            let counts = vyane_ledger::audit::count_recent_windows(
                path,
                Utc::now(),
                &[1.0, 24.0],
                Some(owner),
            );
            let hour = if policy.max_calls_per_hour > 0 {
                counts[0] as u64
            } else {
                0
            };
            let day = if policy.max_calls_per_day > 0 {
                counts[1] as u64
            } else {
                0
            };
            (hour, day)
        }
        _ => (0, 0),
    };
    let timeout_secs = task.timeout.map(|duration| duration.as_secs()).unwrap_or(0);
    for bound in chain {
        let req = vyane_config::PolicyCheckRequest {
            provider: bound.target.provider.as_str().to_owned(),
            sandbox: task.sandbox.as_str().to_owned(),
            timeout_secs,
            recent_hour_calls,
            recent_day_calls,
        };
        let decision = vyane_config::policy::check_policy(policy, &req);
        if !decision.allowed {
            let reason = decision.reason;
            return Err(VyaneError::new(
                ErrorKind::Config,
                format!("dispatch denied by policy: {reason}"),
            )
            .into());
        }
    }
    Ok(())
}

/// `acquire_directory_lock_async` is not `Send` because `OnWaiting` has no
/// `Send` bound. A private thread keeps the dispatch future `Send`.
async fn acquire_checkout_lock(
    locks_dir: PathBuf,
    workdir: PathBuf,
    sandbox: Sandbox,
    options: vyane_ledger::DirectoryLockOptions,
) -> Result<vyane_ledger::DirectoryLockGuard> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("vyane-directory-lock".to_owned())
        .spawn(move || {
            let result = lock_checkout_on_worker(&locks_dir, &workdir, sandbox, options);
            let _ = sender.send(result);
        })
        .context("could not start directory lock worker")?;
    receiver
        .await
        .context("directory lock worker stopped before reporting a result")?
}

fn lock_checkout_on_worker(
    locks_dir: &Path,
    workdir: &Path,
    sandbox: Sandbox,
    options: vyane_ledger::DirectoryLockOptions,
) -> Result<vyane_ledger::DirectoryLockGuard> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(vyane_ledger::DirectoryLockError::Io)?;
    let waiting: vyane_ledger::OnWaiting<'_> = None;
    runtime
        .block_on(vyane_ledger::acquire_directory_lock_async(
            locks_dir, workdir, sandbox, options, waiting,
        ))
        .map_err(anyhow::Error::from)
}

fn default_harness_target_meta(kind: &HarnessKind) -> (&'static str, Protocol) {
    match kind.as_str() {
        "claude-code" => ("anthropic", Protocol::AnthropicMessages),
        "codex-cli" | "codex-app-server" => ("openai", Protocol::OpenaiResponses),
        "cursor-cli" => ("cursor", Protocol::OpenaiResponses),
        "grok-build" => ("xai", Protocol::OpenaiResponses),
        "kimi-code" => ("moonshot", Protocol::OpenaiChat),
        "codebuddy" => ("codebuddy", Protocol::OpenaiChat),
        "opencode" => ("opencode", Protocol::OpenaiChat),
        "agy" => ("antigravity", Protocol::Gemini),
        _ => ("unknown", Protocol::OpenaiChat),
    }
}

fn write_dispatch_audit(owner: &str, audit_path: &Path, selector: &str, outcome: &DispatchOutcome) {
    let record = &outcome.record;
    let duration_seconds = record
        .finished_at
        .signed_duration_since(record.started_at)
        .num_milliseconds() as f64
        / 1000.0;
    let entry = vyane_ledger::AuditEntry {
        timestamp: record.finished_at.to_rfc3339(),
        provider: record.target.provider.as_str().to_owned(),
        task_summary: String::new(),
        status: record.status.as_str().to_owned(),
        duration_seconds,
        profile: selector.to_owned(),
        sandbox: record.sandbox.as_str().to_owned(),
        model: record.target.model.as_str().to_owned(),
        session_id: record.session_id.clone().unwrap_or_default(),
        owner_user_id: owner.to_owned(),
        ..vyane_ledger::AuditEntry::default()
    };
    if vyane_ledger::audit::log_dispatch(audit_path, &entry).is_err() {
        tracing::warn!("dispatch audit log write failed");
    }
}

impl OwnerScopedService {
    /// Scope task metadata to one request, keeping the same owner and policy.
    pub fn for_task_class(&self, class: Option<crate::TaskClass>, labels: &[String]) -> Self {
        let mut scoped = self.clone();
        scoped.service.routing = self.service.routing.clone().for_request(class, labels);
        scoped
    }

    /// Loaded configuration shared across owner scopes.
    #[must_use]
    pub fn config(&self) -> &LoadedConfig {
        self.service.config()
    }

    /// Storage paths shared across owner scopes.
    #[must_use]
    pub fn storage_paths(&self) -> &StoragePaths {
        self.service.storage_paths()
    }

    /// Resolve a selector without performing an owner-sensitive operation.
    pub fn resolve(&self, selector: &str) -> Result<ResolvedTarget> {
        self.service.resolve(selector)
    }

    /// Produce a static, redacted route preview.
    pub fn route_preview(&self, params: RoutePreviewParams) -> Result<RoutePreview> {
        self.service.route_preview(params)
    }

    /// Inspect static configuration.
    pub fn check_config(&self) -> Result<ConfigCheckReport> {
        self.service.check_config()
    }

    /// Static configuration check plus the host sandbox capability report.
    pub fn self_check(&self) -> Result<ServiceSelfCheck> {
        self.service.self_check()
    }

    /// Path-free host sandbox backends.
    #[must_use]
    pub fn sandbox_capabilities(&self) -> SandboxCapabilityReport {
        self.service.sandbox_capabilities()
    }

    /// Open a run-credential lease on the shared broker, if one is attached.
    pub fn open_run_credential(
        &self,
        bound: &BoundTarget,
        caller: &str,
    ) -> std::result::Result<RunCredentialOffer, RunSecretError> {
        self.service.open_run_credential(bound, caller)
    }

    /// Consume a lease opened on this service.
    pub fn consume_run_credential(
        &self,
        lease: &RunSecretLease,
    ) -> std::result::Result<SecretMaterial, RunSecretError> {
        self.service.consume_run_credential(lease)
    }

    /// Build the resident Codex app-server adapter for `bound`.
    pub fn make_codex_app_server(
        &self,
        bound: &BoundTarget,
    ) -> vyane_core::Result<vyane_kernel::Executor> {
        self.service.make_codex_app_server(bound)
    }

    /// Plan a dispatch while retaining this facade's frozen owner authority.
    pub fn plan_dispatch(&self, selector: &str, task: &mut TaskSpec) -> Result<DispatchPlan> {
        self.service.plan_dispatch(selector, task)
    }

    /// Validate side-effect-free dispatch admission before an outer protocol
    /// publishes durable task identity.
    pub fn validate_dispatch_admission(
        &self,
        task: &TaskSpec,
        chain: &[BoundTarget],
    ) -> vyane_core::Result<()> {
        self.service
            .runtime
            .dispatcher
            .validate_harness_sandbox(task, chain)
    }

    /// Plan a full [`DispatchParams`] request (including optional `harness` /
    /// `model` overrides, profile `sandbox` inheritance, monotonic sandbox
    /// ceiling, and trusted explicit-harness admission) without writing durable
    /// metadata or spawning a process.
    pub fn plan_and_validate_dispatch_admission(
        &self,
        params: &DispatchParams,
    ) -> Result<(TaskSpec, DispatchPlan)> {
        let selector = params.target.clone();
        let overrides = RequestTargetOverrides {
            harness: params.harness.clone(),
            model: params.model.clone(),
        };
        let requested_sandbox = params.sandbox;
        let effort = params.effort;
        let mut task = self.task_from_dispatch(params.clone())?;
        validate_user_routing_labels(&task.labels)?;
        let plan = self
            .service
            .plan_request_with_overrides(&selector, &overrides, &mut task, effort)?;
        let verdict = adjudicate_dispatch_plan(
            &self.service.loaded,
            &plan,
            requested_sandbox,
            false,
            &mut task,
        )?;
        verdict.require_explicit_admitted()?;
        if verdict.uses_explicit_assembler() {
            let explicit = self.service.explicit_dispatcher(&self.owner)?;
            explicit.validate_harness_sandbox(&task, &plan.chain)?;
        } else {
            self.dispatcher
                .validate_harness_sandbox(&task, &plan.chain)?;
        }
        Ok((task, plan))
    }

    /// Build a task without reading owner authority from its payload or labels.
    pub fn task_from_dispatch(&self, params: DispatchParams) -> Result<TaskSpec> {
        self.service.task_from_dispatch(params)
    }

    /// Dispatch under the owner frozen when this facade was created.
    pub async fn dispatch(
        &self,
        params: DispatchParams,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.service
            .dispatch_with_options_with(
                &self.dispatcher,
                &self.owner,
                params,
                ServiceDispatchOptions::default(),
                cancel,
            )
            .await
    }

    /// Dispatch under the frozen owner with opt-in execution controls.
    ///
    /// See [`VyaneService::dispatch_with_options`].
    pub async fn dispatch_with_options(
        &self,
        params: DispatchParams,
        options: ServiceDispatchOptions,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.service
            .dispatch_with_options_with(&self.dispatcher, &self.owner, params, options, cancel)
            .await
    }

    /// Dispatch one fresh CLI-harness task under the frozen owner and live
    /// subprocess-spawn authority. Runtime callbacks remain process-local and
    /// are not copied into durable task or run metadata.
    pub async fn dispatch_harness_authorized(
        &self,
        params: DispatchParams,
        spawn_authority: HarnessSpawnAuthority,
        lifecycle_reporter: HarnessLifecycleReporter,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.service
            .dispatch_harness_authorized_with(
                &self.dispatcher,
                &self.owner,
                params,
                spawn_authority,
                lifecycle_reporter,
                cancel,
            )
            .await
    }

    /// Freeze one fresh CLI-only dispatch without constructing an executor or
    /// touching a model/harness. The returned plan must be consumed by the
    /// matching `execute_prepared_harness_authorized` method on this facade.
    pub fn prepare_harness_dispatch(
        &self,
        params: DispatchParams,
    ) -> Result<PreparedHarnessDispatch> {
        self.service
            .prepare_harness_dispatch_with(&self.dispatcher, &self.owner, params)
    }

    /// Consume a plan produced by this owner-scoped facade under live process
    /// spawn and lifecycle authority.
    pub async fn execute_prepared_harness_authorized(
        &self,
        prepared: PreparedHarnessDispatch,
        spawn_authority: HarnessSpawnAuthority,
        lifecycle_reporter: HarnessLifecycleReporter,
        cancel: CancellationToken,
    ) -> Result<DispatchOutcome> {
        self.service
            .execute_prepared_harness_authorized_with(
                &self.dispatcher,
                prepared,
                spawn_authority,
                lifecycle_reporter,
                cancel,
            )
            .await
    }

    /// Stream one single-target dispatch under the frozen owner.
    pub async fn dispatch_stream<F>(
        &self,
        params: DispatchParams,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<Option<DispatchOutcome>>
    where
        F: FnMut(StreamDispatchEvent) + Send,
    {
        self.service
            .dispatch_stream_with(
                &self.dispatcher,
                &self.owner,
                params,
                None,
                cancel,
                on_event,
            )
            .await
    }

    /// Stream one single-target dispatch under the frozen owner, optionally
    /// passing a native harness resume handle.
    pub async fn dispatch_stream_with_resume<F>(
        &self,
        params: DispatchParams,
        resume: Option<String>,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<Option<DispatchOutcome>>
    where
        F: FnMut(StreamDispatchEvent) + Send,
    {
        self.service
            .dispatch_stream_with(
                &self.dispatcher,
                &self.owner,
                params,
                resume,
                cancel,
                on_event,
            )
            .await
    }

    /// Stream one task directly against an explicitly chosen CLI harness under
    /// the frozen owner.
    pub async fn dispatch_harness_stream<F>(
        &self,
        params: HarnessStreamParams,
        cancel: CancellationToken,
        on_event: F,
    ) -> Result<DispatchOutcome>
    where
        F: FnMut(HarnessStreamEvent) + Send,
    {
        self.service
            .dispatch_harness_stream_with(&self.owner, params, None, cancel, on_event)
            .await
    }

    /// Broadcast under the owner frozen when this facade was created.
    pub async fn broadcast(
        &self,
        params: BroadcastParams,
        cancel: CancellationToken,
    ) -> Result<Vec<(String, anyhow::Result<DispatchOutcome>)>> {
        self.service
            .broadcast_with(&self.dispatcher, params, cancel)
            .await
    }

    /// Query only this owner's run records.
    pub async fn history(&self, filter: HistoryFilter) -> Result<Vec<RunRecord>> {
        self.service.history_with(&self.owner, filter).await
    }

    /// Replay terminal dispatch events already stored for one run under the
    /// owner frozen into this facade.
    ///
    /// The read uses the existing dispatch stream. It does not subscribe over
    /// the network or open a second queue. A run stored for another owner
    /// yields no events.
    pub async fn terminal_dispatch_events(&self, run_id: &str) -> Result<Vec<EventRecord>> {
        read_terminal_dispatch_events(
            &EventLog::new(self.service.storage_paths().event_log_dir()),
            &self.owner,
            run_id,
        )
        .await
        .context("read dispatch terminal events")
    }

    /// Query only this owner's allowlisted run views.
    pub async fn history_views(&self, filter: HistoryFilter) -> Result<Vec<RunView>> {
        Ok(self
            .history(filter)
            .await?
            .into_iter()
            .map(RunView::from)
            .collect())
    }

    /// Count only this owner's matching records, including any explicit filter limit.
    pub async fn history_stats(&self, mut filter: HistoryFilter) -> Result<HistoryStats> {
        // RunQuery::None permits a backend default. Request every match explicitly.
        filter.limit = Some(filter.limit.unwrap_or(usize::MAX));
        Ok(HistoryStats::from_records(&self.history(filter).await?))
    }

    fn feedback_store(&self) -> JsonlFeedbackStore {
        JsonlFeedbackStore::new(self.service.storage_paths().feedback_path())
    }

    /// Record a 1–5 rating for one of this owner's runs.
    ///
    /// `source` defaults to `human`; `auto:<rule>` marks a machine rating.
    /// A run that does not exist and a run stored for another owner give the
    /// same `NotFound` error. Ratings are append-only: a new rating for the
    /// same run and source replaces the previous one on read. Routing never
    /// reads ratings.
    pub async fn record_feedback(
        &self,
        run_id: &str,
        rating: u8,
        source: Option<&str>,
    ) -> Result<FeedbackView> {
        let rating = Rating::try_from(rating)?;
        let source = match source {
            None => FeedbackSource::Human,
            Some(raw) => raw.parse::<FeedbackSource>()?,
        };
        self.require_owned_run(run_id).await?;
        let record = FeedbackRecord {
            feedback_id: uuid::Uuid::now_v7().to_string(),
            owner: self.owner.to_string(),
            run_id: run_id.to_owned(),
            rating,
            source,
            recorded_at: Utc::now(),
        };
        self.feedback_store().append(&record).await?;
        Ok(FeedbackView::from(&record))
    }

    /// The id of this owner's most recently recorded run.
    pub async fn last_run_id(&self) -> Result<String> {
        let records = self
            .service
            .runtime
            .ledger
            .query(RunQuery {
                owner: Some(self.owner.to_string()),
                limit: Some(1),
                ..RunQuery::default()
            })
            .await?;
        records
            .into_iter()
            .next()
            .map(|record| record.run_id)
            .ok_or_else(|| VyaneError::new(ErrorKind::NotFound, "no runs recorded").into())
    }

    async fn require_owned_run(&self, run_id: &str) -> Result<()> {
        let absent =
            || -> anyhow::Error { VyaneError::new(ErrorKind::NotFound, "run not found").into() };
        if run_id.is_empty() || run_id.chars().any(char::is_control) {
            return Err(absent());
        }
        let records = self
            .service
            .runtime
            .ledger
            .query(RunQuery {
                owner: Some(self.owner.to_string()),
                limit: Some(usize::MAX),
                ..RunQuery::default()
            })
            .await?;
        if records.iter().any(|record| record.run_id == run_id) {
            Ok(())
        } else {
            Err(absent())
        }
    }

    /// List this owner's folded ratings, most recently recorded first.
    pub async fn feedback(
        &self,
        run_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<FeedbackList> {
        let page = self
            .feedback_store()
            .query(FeedbackQuery {
                owner: self.owner.to_string(),
                run_id: run_id.map(str::to_owned),
                limit,
            })
            .await?;
        Ok(FeedbackList::new(
            page.records.iter().map(FeedbackView::from).collect(),
            page.skipped_lines,
        ))
    }

    /// Group this owner's matching runs and report outcome statistics.
    ///
    /// Ratings are joined by `(owner, run_id)`. Only human ratings count
    /// unless `include_auto_ratings` is set. This is read-only, and routing
    /// does not read it.
    pub async fn outcomes(
        &self,
        mut filter: HistoryFilter,
        group_by: Vec<OutcomeDimension>,
        include_auto_ratings: bool,
    ) -> Result<OutcomeReport> {
        validate_outcome_group_by(&group_by)?;
        if filter
            .since
            .zip(filter.until)
            .is_some_and(|(since, until)| since > until)
        {
            return Err(
                VyaneError::new(ErrorKind::Config, "since must not be later than until").into(),
            );
        }
        filter.limit = Some(filter.limit.unwrap_or(usize::MAX));
        let records = self.history(filter).await?;
        let index = self
            .feedback_store()
            .latest_by_run(&self.owner, include_auto_ratings)
            .await?;
        let groups = summarize_outcomes(&records, &index.ratings, &group_by);
        Ok(OutcomeReport::new(
            group_by,
            include_auto_ratings,
            records.len(),
            groups,
            index.skipped_lines,
        ))
    }

    /// List only this owner's legacy session records.
    pub async fn sessions(&self) -> Result<Vec<vyane_core::SessionRecord>> {
        self.service
            .runtime
            .sessions
            .list(&self.owner)
            .await
            .context("list sessions")
    }

    /// List only this owner's redacted session views.
    pub async fn session_views(&self) -> Result<Vec<SessionView>> {
        self.service.session_views_with(&self.owner).await
    }

    /// Inspect one session in this owner namespace. A foreign session with the
    /// same identifier is indistinguishable from an absent session.
    pub async fn session(&self, session_id: &str) -> vyane_core::Result<Option<SessionView>> {
        self.service.session_with(&self.owner, session_id).await
    }

    /// Reset native continuity only in this owner namespace.
    pub async fn reset_native_session(
        &self,
        session_id: &str,
        expected_revision: u64,
    ) -> vyane_core::Result<SessionView> {
        self.service
            .reset_native_session_with(&self.owner, session_id, expected_revision)
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;

    use async_trait::async_trait;
    use tempfile::TempDir;
    use vyane_config::{ProfilePatch, ResolvedConfig};
    use vyane_core::{
        AdapterTransport, Attempt, ChatClient, ChatMessage, ChatOutcome, ChatRequest, HarnessKind,
        Ledger, ModelId, NativeSessionBinding, NativeSessionDomain, Protocol, ProviderId, Role,
        RunRecord, SessionRecord, SessionStore, WorkdirIdentity,
    };
    use vyane_kernel::{Dispatcher, Executor, ExecutorFactory};
    use vyane_ledger::{FsSessionStore, JsonlLedger};
    use vyane_provider::{Provider, ProviderRegistry};

    use super::*;

    fn target() -> Target {
        Target {
            provider: ProviderId::new("provider"),
            protocol: Protocol::OpenaiChat,
            harness: None,
            model: ModelId::new("model"),
        }
    }

    fn service(directory: &TempDir) -> VyaneService {
        VyaneService::from_loaded_with_paths(
            LoadedConfig {
                config: ResolvedConfig::default(),
                files: Vec::new(),
                secrets: BTreeMap::new(),
            },
            StoragePaths::from_data_dir(directory.path()),
        )
        .unwrap()
    }

    #[test]
    fn empty_dispatch_session_is_a_config_error() {
        let directory = TempDir::new().unwrap();
        let service = service(&directory);
        let result = service.task_from_dispatch(DispatchParams {
            task: "hello".into(),
            target: "provider/model".into(),
            harness: None,
            model: None,
            workdir: None,
            sandbox: Some(Sandbox::ReadOnly),
            session: Some(String::new()),
            system: None,
            timeout_secs: None,
            labels: Vec::new(),
            effort: None,
        });
        let Err(error) = result else {
            panic!("empty session must not panic or succeed");
        };
        let vyane = error.downcast_ref::<vyane_core::VyaneError>().unwrap();
        assert_eq!(vyane.kind, ErrorKind::Config);
    }

    struct PrincipalResolver;

    struct PrincipalAuthenticator;

    impl crate::PrincipalAuthenticator for PrincipalAuthenticator {
        fn authenticate(&self, credential: &[u8]) -> Result<String> {
            Ok(std::str::from_utf8(credential)?.to_string())
        }
    }

    impl crate::PrincipalOwnerResolver for PrincipalResolver {
        fn resolve_owner(&self, principal: &crate::AuthenticatedPrincipal) -> Result<String> {
            Ok(format!("tenant-{}", principal.subject()))
        }
    }

    fn owner_context(subject: &str) -> OwnerContext {
        crate::OwnerContextFactory::new(
            Arc::new(PrincipalAuthenticator),
            Arc::new(PrincipalResolver),
        )
        .authenticate(subject.as_bytes())
        .unwrap()
    }

    struct SuccessfulChat;

    #[async_trait]
    impl ChatClient for SuccessfulChat {
        fn protocol(&self) -> Protocol {
            Protocol::OpenaiChat
        }

        async fn complete(&self, _: ChatRequest) -> vyane_core::Result<ChatOutcome> {
            Ok(ChatOutcome {
                text: "ok".into(),
                ..Default::default()
            })
        }
    }

    struct SuccessfulFactory;

    impl ExecutorFactory for SuccessfulFactory {
        fn make(&self, _: &BoundTarget) -> vyane_core::Result<Executor> {
            Ok(Executor::Chat(Arc::new(SuccessfulChat)))
        }
    }

    fn executable_service(directory: &TempDir) -> VyaneService {
        let paths = StoragePaths::from_data_dir(directory.path());
        std::fs::create_dir_all(&paths.sessions_dir).unwrap();
        let ledger: Arc<dyn Ledger> = Arc::new(JsonlLedger::new(&paths.ledger_path));
        let sessions: Arc<dyn SessionStore> = Arc::new(FsSessionStore::new(&paths.sessions_dir));
        let dispatcher = Dispatcher::new(
            Arc::new(SuccessfulFactory),
            Arc::clone(&ledger),
            Arc::clone(&sessions),
        );
        let mut providers = ProviderRegistry::new();
        providers.insert(
            "provider",
            Provider {
                base_url: "https://example.invalid".into(),
                api_key_env: None,
                auth_style: vyane_core::AuthStyle::Bearer,
                protocol: Protocol::OpenaiChat,
                default_model: Some(ModelId::new("model")),
                extra: Default::default(),
                env_inject: Default::default(),
            },
        );
        let loaded = LoadedConfig {
            config: ResolvedConfig {
                providers,
                profiles: BTreeMap::from([(
                    "test".into(),
                    ProfilePatch {
                        provider: Some("provider".into()),
                        protocol: Some(Protocol::OpenaiChat),
                        harness: Some("none".into()),
                        model: Some(ModelId::new("model")),
                        ..Default::default()
                    },
                )]),
                native_permission_ceilings: Vec::new(),
                harness_permission_ceilings: Vec::new(),
                model_rates: Default::default(),
            },
            files: Vec::new(),
            secrets: BTreeMap::new(),
        };
        VyaneService {
            routing: crate::ManagedRouting::default(),
            loaded: Arc::new(loaded),
            runtime: Arc::new(Runtime {
                dispatcher,
                ledger,
                sessions,
            }),
            storage_paths: Arc::new(paths),
            rules: None,
            secret_broker: None,
        }
    }

    fn dispatch_params(labels: Vec<String>) -> DispatchParams {
        DispatchParams {
            task: "task".into(),
            target: "test".into(),
            harness: None,
            model: None,
            workdir: None,
            sandbox: Some(Sandbox::ReadOnly),
            session: None,
            system: None,
            timeout_secs: None,
            labels,
            effort: None,
        }
    }

    fn record(owner: &str, session_id: &str) -> SessionRecord {
        let now = Utc::now();
        SessionRecord {
            session_id: session_id.into(),
            owner: owner.into(),
            target: target(),
            native_session_id: Some("CANARY_NATIVE_ID".into()),
            transcript: vec![ChatMessage {
                role: Role::User,
                content: "CANARY_TRANSCRIPT_BODY".into(),
            }],
            created_at: now,
            updated_at: now,
            run_count: 4,
        }
    }

    #[test]
    fn bound_session_view_omits_every_native_authority_field() {
        let mut record = record("local", "session");
        record.native_session_id = None;
        let domain = NativeSessionDomain {
            runtime: "CANARY_RUNTIME".into(),
            harness: HarnessKind::ClaudeCode,
            provider: ProviderId::new("provider"),
            protocol: Protocol::AnthropicMessages,
            model: ModelId::new("model"),
            endpoint_routing_digest: "CANARY_ENDPOINT_DIGEST".into(),
            canonical_workdir: "/CANARY_WORKDIR".into(),
            workdir_identity: WorkdirIdentity {
                device: 123,
                inode: 456,
            },
            checkpoint_namespace: "CANARY_CHECKPOINT".into(),
            checkpoint_schema: 1,
            account_scope_digest: "CANARY_ACCOUNT_DIGEST".into(),
            runtime_scope_digest: "CANARY_RUNTIME_DIGEST".into(),
        };
        let view = SessionView::from(SessionSnapshot {
            record,
            session_revision: 7,
            native_session: NativeSessionState::Bound {
                binding: Box::new(NativeSessionBinding {
                    native_session_id: "CANARY_BOUND_ID".into(),
                    domain,
                }),
            },
        });

        assert_eq!(view.native_state, SessionNativeState::Bound);
        assert!(!view.native_resume_available);
        assert_eq!(view.session_revision, 7);
        assert_eq!(view.transcript_messages, 1);
        let wire = serde_json::to_string(&view).unwrap();
        for canary in [
            "CANARY_TRANSCRIPT_BODY",
            "CANARY_BOUND_ID",
            "CANARY_RUNTIME",
            "CANARY_ENDPOINT_DIGEST",
            "CANARY_WORKDIR",
            "CANARY_CHECKPOINT",
            "CANARY_ACCOUNT_DIGEST",
        ] {
            assert!(!wire.contains(canary), "leaked {canary}");
        }
        let compatible: SessionRecord = serde_json::from_str(&wire).unwrap();
        assert_eq!(compatible.session_id, "session");
        assert!(compatible.native_session_id.is_none());
        assert!(compatible.transcript.is_empty());
    }

    #[test]
    fn run_view_omits_prompt_path_labels_messages_and_session_id() {
        let now = Utc::now();
        let record = RunRecord {
            run_id: "run".into(),
            owner: "CANARY_OWNER".into(),
            started_at: now,
            finished_at: now,
            task_digest: "CANARY_TASK_DIGEST".into(),
            task_preview: Some("CANARY_PROMPT".into()),
            workdir: Some("/CANARY_WORKDIR".into()),
            sandbox: Sandbox::ReadOnly,
            target: target(),
            transport: AdapterTransport::DirectHttp,
            attempts: vec![Attempt {
                target: target(),
                transport: AdapterTransport::DirectHttp,
                started_at: now,
                duration_ms: 1,
                outcome: AttemptOutcome::Err {
                    kind: ErrorKind::Protocol,
                    message: "CANARY_ATTEMPT_ERROR".into(),
                    failed_over: false,
                },
            }],
            status: RunStatus::Error,
            usage: None,
            cost_usd: None,
            session_id: Some("CANARY_SESSION_ID".into()),
            output_chars: None,
            error: Some("CANARY_TERMINAL_ERROR".into()),
            effective_model: None,
            labels: BTreeMap::from([("CANARY_LABEL".into(), "CANARY_VALUE".into())]),
        };

        let view = RunView::from(record);
        assert!(view.session_attached);
        assert_eq!(view.terminal_error_kind, Some(ErrorKind::Protocol));
        let wire = serde_json::to_string(&view).unwrap();
        for canary in [
            "CANARY_OWNER",
            "CANARY_TASK_DIGEST",
            "CANARY_PROMPT",
            "CANARY_WORKDIR",
            "CANARY_ATTEMPT_ERROR",
            "CANARY_SESSION_ID",
            "CANARY_TERMINAL_ERROR",
            "CANARY_LABEL",
            "CANARY_VALUE",
        ] {
            assert!(!wire.contains(canary), "leaked {canary}");
        }
        let mut compatible: RunRecord = serde_json::from_str(&wire).unwrap();
        assert_eq!(compatible.task_digest, "redacted");
        let AttemptOutcome::Err { message, .. } = &compatible.attempts[0].outcome else {
            panic!("expected compatible error attempt");
        };
        assert_eq!(message, "attempt failed");

        compatible.status = RunStatus::Success;
        compatible.error = None;
        compatible.attempts[0].outcome = AttemptOutcome::Ok;
        let success_wire = serde_json::to_string(&RunView::from(compatible)).unwrap();
        let success: RunRecord = serde_json::from_str(&success_wire).unwrap();
        assert_eq!(success.status, RunStatus::Success);
        assert!(matches!(success.attempts[0].outcome, AttemptOutcome::Ok));
    }

    #[tokio::test]
    async fn service_lists_inspects_and_resets_only_the_local_owner() {
        let directory = crate::test_support::private_tempdir();
        let service = service(&directory);
        service
            .runtime()
            .sessions
            .save("local", &record("local", "shared"))
            .await
            .unwrap();
        service
            .runtime()
            .sessions
            .save("other", &record("other", "foreign-only"))
            .await
            .unwrap();

        let listed = service.session_views().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, "shared");
        assert_eq!(listed[0].native_state, SessionNativeState::LegacyUnbound);
        assert!(!listed[0].native_resume_available);
        let revision = listed[0].session_revision;

        assert!(service.session("foreign-only").await.unwrap().is_none());
        let foreign_reset = service
            .reset_native_session("foreign-only", 0)
            .await
            .unwrap_err();
        assert_eq!(foreign_reset.kind, ErrorKind::NotFound);
        let foreign = service
            .runtime()
            .sessions
            .load_snapshot("other", "foreign-only")
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            foreign.native_session,
            NativeSessionState::LegacyUnbound { .. }
        ));
        let reset = service
            .reset_native_session("shared", revision)
            .await
            .unwrap();
        assert_eq!(reset.native_state, SessionNativeState::Absent);
        assert_eq!(reset.session_revision, revision + 1);
        assert_eq!(reset.run_count, 4);
        assert_eq!(reset.transcript_messages, 1);

        let conflict = service
            .reset_native_session("shared", revision)
            .await
            .unwrap_err();
        assert_eq!(conflict.kind, ErrorKind::Conflict);

        service
            .runtime()
            .sessions
            .save("local", &record("local", "race"))
            .await
            .unwrap();
        let race_revision = service
            .session("race")
            .await
            .unwrap()
            .unwrap()
            .session_revision;
        let first = service.clone();
        let second = service.clone();
        let (left, right) = tokio::join!(
            first.reset_native_session("race", race_revision),
            second.reset_native_session("race", race_revision),
        );
        let outcomes = [left, right];
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|result| result.as_ref().err())
                .filter(|error| error.kind == ErrorKind::Conflict)
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn scoped_dispatch_and_broadcast_persist_only_the_frozen_owner() {
        let directory = crate::test_support::private_tempdir();
        let service = executable_service(&directory);
        let owner_a = service.scope(owner_context("a"));
        let owner_b = service.scope(owner_context("b"));

        // Payload labels are data, never owner authority. Creating the future
        // after the scope and moving it to another task preserves owner A.
        let spawned = owner_a.clone();
        tokio::spawn(async move {
            spawned
                .dispatch(
                    dispatch_params(vec!["owner=tenant-b".into()]),
                    CancellationToken::new(),
                )
                .await
        })
        .await
        .unwrap()
        .unwrap();

        owner_b
            .dispatch(dispatch_params(Vec::new()), CancellationToken::new())
            .await
            .unwrap();
        owner_a
            .broadcast(
                BroadcastParams {
                    task: "broadcast".into(),
                    targets: "test,test".into(),
                    workdir: None,
                    sandbox: Sandbox::ReadOnly,
                    system: None,
                    timeout_secs: None,
                    labels: vec!["owner=tenant-b".into()],
                    effort: None,
                },
                CancellationToken::new(),
            )
            .await
            .unwrap();

        let a_runs = owner_a.history(HistoryFilter::default()).await.unwrap();
        let b_runs = owner_b.history(HistoryFilter::default()).await.unwrap();
        assert_eq!(a_runs.len(), 3);
        assert!(a_runs.iter().all(|run| run.owner == "tenant-a"));
        assert_eq!(b_runs.len(), 1);
        assert!(b_runs.iter().all(|run| run.owner == "tenant-b"));
        assert_eq!(
            a_runs
                .iter()
                .filter(|run| run.labels.get("owner").is_some_and(|v| v == "tenant-b"))
                .count(),
            3
        );

        let mut same_a = a_runs[0].clone();
        same_a.run_id = "shared-run".into();
        same_a.owner = "tenant-a".into();
        let mut same_b = same_a.clone();
        same_b.owner = "tenant-b".into();
        service.runtime().ledger.append(&same_a).await.unwrap();
        service.runtime().ledger.append(&same_b).await.unwrap();
        let a_shared = owner_a
            .history(HistoryFilter::default())
            .await
            .unwrap()
            .into_iter()
            .filter(|run| run.run_id == "shared-run")
            .collect::<Vec<_>>();
        let b_shared = owner_b
            .history(HistoryFilter::default())
            .await
            .unwrap()
            .into_iter()
            .filter(|run| run.run_id == "shared-run")
            .collect::<Vec<_>>();
        assert_eq!(a_shared.len(), 1);
        assert_eq!(a_shared[0].owner, "tenant-a");
        assert_eq!(b_shared.len(), 1);
        assert_eq!(b_shared[0].owner, "tenant-b");
    }

    fn rated_record(run_id: &str, owner: &str, provider: &str) -> RunRecord {
        let now = Utc::now();
        RunRecord {
            run_id: run_id.into(),
            owner: owner.into(),
            started_at: now,
            finished_at: now,
            task_digest: "d".into(),
            task_preview: None,
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            target: Target {
                provider: ProviderId::new(provider),
                ..target()
            },
            transport: AdapterTransport::DirectHttp,
            attempts: Vec::new(),
            status: RunStatus::Success,
            usage: None,
            cost_usd: None,
            session_id: None,
            output_chars: None,
            error: None,
            effective_model: None,
            labels: BTreeMap::new(),
        }
    }

    fn error_kind(error: &anyhow::Error) -> ErrorKind {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<VyaneError>())
            .map(|error| error.kind)
            .unwrap()
    }

    #[tokio::test]
    async fn feedback_treats_foreign_runs_as_absent_and_outcomes_join_only_own_ratings() {
        let directory = crate::test_support::private_tempdir();
        let service = service(&directory);
        for record in [
            rated_record("run-a1", "tenant-alice", "p1"),
            rated_record("run-a2", "tenant-alice", "p2"),
            rated_record("run-b1", "tenant-bob", "p1"),
        ] {
            service.runtime().ledger.append(&record).await.unwrap();
        }
        let alice = service.scope(owner_context("alice"));
        let bob = service.scope(owner_context("bob"));

        let view = alice.record_feedback("run-a1", 4, None).await.unwrap();
        assert_eq!(view.run_id, "run-a1");
        assert_eq!(view.rating, 4);
        assert_eq!(view.source, "human");
        let body = serde_json::to_value(&view).unwrap();
        assert!(body.get("owner").is_none());

        // A foreign run and an absent run produce the same NotFound shape.
        let foreign = alice.record_feedback("run-b1", 1, None).await.unwrap_err();
        let absent = alice.record_feedback("run-zz", 1, None).await.unwrap_err();
        assert_eq!(error_kind(&foreign), ErrorKind::NotFound);
        assert_eq!(foreign.to_string(), absent.to_string());
        for (rating, source) in [(0, None), (6, None), (3, Some("robot")), (3, Some("auto:"))] {
            let error = alice
                .record_feedback("run-a1", rating, source)
                .await
                .unwrap_err();
            assert_eq!(error_kind(&error), ErrorKind::Config);
        }

        bob.record_feedback("run-b1", 1, None).await.unwrap();
        bob.record_feedback("run-b1", 2, Some("auto:tests"))
            .await
            .unwrap();
        alice
            .record_feedback("run-a2", 2, Some("auto:tests"))
            .await
            .unwrap();
        let alice_list = alice.feedback(None, None).await.unwrap();
        assert_eq!(alice_list.items.len(), 2);
        assert!(
            alice_list
                .items
                .iter()
                .all(|item| item.run_id.starts_with("run-a"))
        );
        assert!(
            alice
                .feedback(Some("run-b1"), None)
                .await
                .unwrap()
                .items
                .is_empty()
        );
        assert_eq!(bob.feedback(None, None).await.unwrap().items.len(), 2);

        assert_eq!(alice.last_run_id().await.unwrap(), "run-a2");
        let nobody = service.scope(owner_context("carol"));
        assert_eq!(
            error_kind(&nobody.last_run_id().await.unwrap_err()),
            ErrorKind::NotFound
        );

        let report = alice
            .outcomes(
                HistoryFilter::default(),
                vec![OutcomeDimension::Provider],
                false,
            )
            .await
            .unwrap();
        assert_eq!(report.total_runs, 2);
        assert_eq!(report.groups.len(), 2);
        assert_eq!(report.groups[0].rating_count, 1);
        assert_eq!(report.groups[0].average_rating(), Some(4.0));
        assert_eq!(report.groups[1].rating_count, 0);
        let with_auto = alice
            .outcomes(
                HistoryFilter::default(),
                vec![OutcomeDimension::Provider],
                true,
            )
            .await
            .unwrap();
        assert_eq!(with_auto.groups[1].rating_count, 1);
        assert_eq!(with_auto.groups[1].average_rating(), Some(2.0));
        for (group_by, filter) in [
            (Vec::new(), HistoryFilter::default()),
            (
                vec![OutcomeDimension::Model, OutcomeDimension::Model],
                HistoryFilter::default(),
            ),
            (
                vec![OutcomeDimension::Model],
                HistoryFilter {
                    since: Some(Utc::now()),
                    until: Some(Utc::now() - chrono::Duration::hours(1)),
                    ..HistoryFilter::default()
                },
            ),
        ] {
            let error = alice.outcomes(filter, group_by, false).await.unwrap_err();
            assert_eq!(error_kind(&error), ErrorKind::Config);
        }
    }

    #[tokio::test]
    async fn scoped_terminal_dispatch_read_hides_another_owners_run() {
        let directory = crate::test_support::private_tempdir();
        let service = service(&directory);
        let now = Utc::now();
        let mut record = RunRecord {
            run_id: "run-a".into(),
            owner: "tenant-alice".into(),
            started_at: now,
            finished_at: now,
            task_digest: "CANARY_DIGEST".into(),
            task_preview: Some("CANARY_PROMPT".into()),
            workdir: Some("/CANARY_WORKDIR".into()),
            sandbox: Sandbox::ReadOnly,
            target: target(),
            transport: AdapterTransport::DirectHttp,
            attempts: Vec::new(),
            status: RunStatus::Success,
            usage: None,
            cost_usd: None,
            session_id: Some("CANARY_SESSION".into()),
            output_chars: None,
            error: Some("CANARY_ERROR".into()),
            effective_model: None,
            labels: BTreeMap::from([("CANARY_LABEL".into(), "CANARY_VALUE".into())]),
        };
        service.runtime().ledger.append(&record).await.unwrap();
        record.run_id = "run-other".into();
        record.status = RunStatus::Cancelled;
        service.runtime().ledger.append(&record).await.unwrap();
        record.run_id = "run-b".into();
        record.owner = "tenant-bob".into();
        record.status = RunStatus::Error;
        service.runtime().ledger.append(&record).await.unwrap();

        let alice = service.scope(owner_context("alice"));
        let bob = service.scope(owner_context("bob"));
        let alice_run = alice.terminal_dispatch_events("run-a").await.unwrap();
        let bob_reads_alice = bob.terminal_dispatch_events("run-a").await.unwrap();
        let alice_reads_bob = alice.terminal_dispatch_events("run-b").await.unwrap();
        let bob_run = bob.terminal_dispatch_events("run-b").await.unwrap();

        assert_eq!(alice_run.len(), 1);
        assert_eq!(alice_run[0].owner, "tenant-alice");
        assert_eq!(
            alice_run[0]
                .payload
                .get("run_id")
                .and_then(|value| value.as_str()),
            Some("run-a")
        );
        assert!(bob_reads_alice.is_empty());
        assert!(alice_reads_bob.is_empty());
        assert_eq!(bob_run.len(), 1);
        assert_eq!(bob_run[0].owner, "tenant-bob");
        let wire = serde_json::to_string(&alice_run[0]).unwrap();
        for canary in [
            "CANARY_DIGEST",
            "CANARY_PROMPT",
            "CANARY_WORKDIR",
            "CANARY_SESSION",
            "CANARY_ERROR",
            "CANARY_LABEL",
            "CANARY_VALUE",
        ] {
            assert!(!wire.contains(canary), "leaked {canary}");
        }
    }

    #[tokio::test]
    async fn authorized_service_dispatch_rejects_http_and_sessions_without_a_run() {
        let directory = crate::test_support::private_tempdir();
        let service = executable_service(&directory);
        let scoped = service.scope(owner_context("authorized"));
        let authority = || HarnessSpawnAuthority::new(|| true);
        let reporter = || HarnessLifecycleReporter::new(|_| Ok(()));

        let error = scoped
            .dispatch_harness_authorized(
                dispatch_params(Vec::new()),
                authority(),
                reporter(),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        let typed = error
            .downcast_ref::<vyane_core::VyaneError>()
            .expect("kernel rejection retains its typed error");
        assert_eq!(typed.kind, ErrorKind::Unsupported);

        let mut session = dispatch_params(Vec::new());
        session.session = Some("existing".into());
        let error = scoped
            .dispatch_harness_authorized(session, authority(), reporter(), CancellationToken::new())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("fresh sessionless execution"));
        assert!(
            scoped
                .history(HistoryFilter::default())
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn scoped_sessions_isolate_same_id_and_reset_cannot_cross_owner() {
        let directory = crate::test_support::private_tempdir();
        let service = service(&directory);
        let owner_a = service.scope(owner_context("a"));
        let owner_b = service.scope(owner_context("b"));
        service
            .runtime()
            .sessions
            .save("tenant-a", &record("tenant-a", "shared"))
            .await
            .unwrap();
        service
            .runtime()
            .sessions
            .save("tenant-b", &record("tenant-b", "shared"))
            .await
            .unwrap();

        let a = owner_a.session("shared").await.unwrap().unwrap();
        let b = owner_b.session("shared").await.unwrap().unwrap();
        assert_eq!(owner_a.session_views().await.unwrap().len(), 1);
        assert_eq!(owner_b.sessions().await.unwrap().len(), 1);

        owner_a
            .reset_native_session("shared", a.session_revision)
            .await
            .unwrap();
        let b_after = owner_b.session("shared").await.unwrap().unwrap();
        assert_eq!(b_after.session_revision, b.session_revision);
        assert_eq!(b_after.native_state, SessionNativeState::LegacyUnbound);

        // A resource that exists only in B is absent from A, including reset.
        service
            .runtime()
            .sessions
            .save("tenant-b", &record("tenant-b", "foreign-only"))
            .await
            .unwrap();
        assert!(owner_a.session("foreign-only").await.unwrap().is_none());
        let error = owner_a
            .reset_native_session("foreign-only", 0)
            .await
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
    }

    #[test]
    fn session_native_state_display_matches_as_str() {
        assert_eq!(SessionNativeState::Absent.to_string(), "absent");
        assert_eq!(SessionNativeState::LegacyUnbound.as_str(), "legacy_unbound");
        assert_eq!(SessionNativeState::Bound.to_string(), "bound");
        assert_eq!(SessionNativeState::Unknown.as_str(), "unknown");
    }

    #[test]
    fn run_attempt_outcome_view_kind_tokens_are_snake_case_without_payload() {
        assert_eq!(RunAttemptOutcomeView::Ok.as_str(), "ok");
        assert_eq!(
            RunAttemptOutcomeView::Err {
                kind: ErrorKind::Other,
                message: "secret-message",
                failed_over: true,
            }
            .as_str(),
            "err"
        );
        assert!(
            !RunAttemptOutcomeView::Err {
                kind: ErrorKind::Other,
                message: "secret-message",
                failed_over: true,
            }
            .as_str()
            .contains("secret")
        );
    }

    struct MockExplicitHarness {
        kind: HarnessKind,
        streaming: bool,
        events: Vec<HarnessStreamEvent>,
        reply: String,
        native_id: Option<String>,
        seen_jobs: std::sync::Arc<std::sync::Mutex<Vec<HarnessJob>>>,
    }

    #[async_trait::async_trait]
    impl Harness for MockExplicitHarness {
        fn kind(&self) -> HarnessKind {
            self.kind.clone()
        }

        async fn available(&self) -> bool {
            true
        }

        async fn run(
            &self,
            job: HarnessJob,
            _cancel: CancellationToken,
        ) -> vyane_core::Result<vyane_core::HarnessOutcome> {
            self.seen_jobs.lock().unwrap().push(job);
            Ok(vyane_core::HarnessOutcome {
                text: self.reply.clone(),
                native_session_id: self.native_id.clone(),
                usage: None,
                model: None,
                exit_code: 0,
                duration: std::time::Duration::from_millis(5),
            })
        }

        async fn run_stream(
            &self,
            job: HarnessJob,
            _cancel: CancellationToken,
            mut on_event: Box<dyn FnMut(HarnessStreamEvent) + Send + Sync>,
        ) -> vyane_core::Result<vyane_core::HarnessOutcome> {
            if !self.streaming {
                return Err(VyaneError::unsupported("mock non-streaming harness"));
            }
            self.seen_jobs.lock().unwrap().push(job);
            for event in &self.events {
                on_event(event.clone());
            }
            Ok(vyane_core::HarnessOutcome {
                text: self.reply.clone(),
                native_session_id: self.native_id.clone(),
                usage: None,
                model: None,
                exit_code: 0,
                duration: std::time::Duration::from_millis(5),
            })
        }
    }

    fn explicit_params(
        harness: &str,
        sandbox: Sandbox,
        resume: Option<&str>,
    ) -> HarnessStreamParams {
        HarnessStreamParams {
            harness: HarnessKind::from(harness),
            task: "say hi".into(),
            model: Some("test-model".into()),
            workdir: None,
            sandbox,
            resume: resume.map(str::to_string),
            system: None,
            effort: Some(Effort::High),
            timeout_secs: None,
            labels: Vec::new(),
        }
    }

    #[tokio::test]
    async fn explicit_harness_stream_forwards_resume_sandbox_effort_and_records_ledger() {
        let directory = crate::test_support::private_tempdir();
        let svc = service(&directory);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let adapter: Arc<dyn Harness> = Arc::new(MockExplicitHarness {
            kind: HarnessKind::Other("grok-build".into()),
            streaming: true,
            events: vec![
                HarnessStreamEvent::ReasoningDelta("thinking".into()),
                HarnessStreamEvent::ToolUse {
                    name: "read_file".into(),
                    summary: r#"{"target_file":"src/lib.rs"}"#.into(),
                },
                HarnessStreamEvent::Delta("hello".into()),
            ],
            reply: "hello".into(),
            native_id: Some("grok-session-2".into()),
            seen_jobs: std::sync::Arc::clone(&seen),
        });

        let mut received = Vec::new();
        let outcome = svc
            .dispatch_harness_stream_with(
                "local",
                explicit_params("grok-build", Sandbox::Write, Some("grok-session-1")),
                Some(adapter),
                CancellationToken::new(),
                |event| received.push(event),
            )
            .await
            .unwrap();

        assert_eq!(outcome.record.status, RunStatus::Success);
        assert_eq!(outcome.output.as_deref(), Some("hello"));
        assert_eq!(outcome.native_session_id.as_deref(), Some("grok-session-2"));
        assert_eq!(outcome.record.sandbox, Sandbox::Write);
        assert_eq!(
            outcome
                .record
                .target
                .harness
                .as_ref()
                .map(HarnessKind::as_str),
            Some("grok-build")
        );
        assert_eq!(received.len(), 3);

        {
            let jobs = seen.lock().unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0].resume.as_deref(), Some("grok-session-1"));
            assert_eq!(jobs[0].sandbox, Sandbox::Write);
            assert_eq!(jobs[0].model.as_str(), "test-model");
            assert_eq!(jobs[0].params.effort, Some(Effort::High));
        }

        let history = svc.history(HistoryFilter::default()).await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].status, RunStatus::Success);
    }

    #[tokio::test]
    async fn explicit_harness_stream_falls_back_to_oneshot_run_for_non_streaming_adapters() {
        let directory = crate::test_support::private_tempdir();
        let svc = service(&directory);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let adapter: Arc<dyn Harness> = Arc::new(MockExplicitHarness {
            kind: HarnessKind::OpenCode,
            streaming: false,
            events: Vec::new(),
            reply: "oneshot answer".into(),
            native_id: Some("oc-sess-1".into()),
            seen_jobs: std::sync::Arc::clone(&seen),
        });

        let mut received = Vec::new();
        let outcome = svc
            .dispatch_harness_stream_with(
                "local",
                explicit_params("opencode", Sandbox::ReadOnly, None),
                Some(adapter),
                CancellationToken::new(),
                |event| received.push(event),
            )
            .await
            .unwrap();

        assert_eq!(outcome.record.status, RunStatus::Success);
        assert_eq!(outcome.output.as_deref(), Some("oneshot answer"));
        assert_eq!(outcome.native_session_id.as_deref(), Some("oc-sess-1"));
        assert_eq!(received.len(), 1);
        assert!(matches!(
            &received[0],
            HarnessStreamEvent::Delta(text) if text == "oneshot answer"
        ));
        // OpenCode maps no effort: the requested `high` is dropped, not sent.
        let jobs = seen.lock().unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].params.effort, None);
    }

    #[tokio::test]
    async fn explicit_harness_stream_validates_harness_sandbox_and_resume_before_spawn() {
        let directory = crate::test_support::private_tempdir();
        let svc = service(&directory);

        // Unknown harness fails closed.
        let err = svc
            .dispatch_harness_stream(
                explicit_params("unknown-harness", Sandbox::ReadOnly, None),
                CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unsupported explicit CLI harness"));

        // Unsupported sandbox for grok-build (ReadOnly) fails closed.
        let err = svc
            .dispatch_harness_stream(
                explicit_params("grok-build", Sandbox::ReadOnly, None),
                CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not support `read-only`"));

        // Unsupported sandbox for cursor-cli (Write) fails closed.
        let err = svc
            .dispatch_harness_stream(
                explicit_params("cursor-cli", Sandbox::Write, None),
                CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not support `write`"));

        // A level outside a non-empty declared set fails closed. The level was
        // chosen for this request, so the remedy points at the request.
        for (harness, effort) in [("codex-cli", Effort::Max), ("agy", Effort::Xhigh)] {
            let mut params = explicit_params(harness, Sandbox::ReadOnly, None);
            params.effort = Some(effort);
            let err = svc
                .dispatch_harness_stream(params, CancellationToken::new(), |_| {})
                .await
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(
                    &HarnessKind::from(harness).unsupported_request_effort_message(effort)
                ),
                "{harness}: {err}"
            );
            assert!(!err.contains("sandbox"), "{harness}: {err}");
        }

        // Invalid resume handles fail closed before spawn.
        let err = svc
            .dispatch_harness_stream(
                explicit_params("claude-code", Sandbox::ReadOnly, Some("-rf")),
                CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("resume handle"));

        // Cursor requires a hyphenated UUID for resume.
        let err = svc
            .dispatch_harness_stream(
                explicit_params("cursor-cli", Sandbox::ReadOnly, Some("not-a-uuid")),
                CancellationToken::new(),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("hyphenated UUID"));

        // Pre-cancelled token records Cancelled without invoking the adapter.
        let cancel = CancellationToken::new();
        cancel.cancel();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let adapter: Arc<dyn Harness> = Arc::new(MockExplicitHarness {
            kind: HarnessKind::ClaudeCode,
            streaming: true,
            events: Vec::new(),
            reply: "unused".into(),
            native_id: None,
            seen_jobs: std::sync::Arc::clone(&seen),
        });
        let outcome = svc
            .dispatch_harness_stream_with(
                "local",
                explicit_params("claude-code", Sandbox::ReadOnly, None),
                Some(adapter),
                cancel,
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(outcome.record.status, RunStatus::Cancelled);
        assert!(seen.lock().unwrap().is_empty());
    }
}
