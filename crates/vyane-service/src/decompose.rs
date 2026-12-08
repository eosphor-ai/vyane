//! Opt-in layered decomposition runner.
//!
//! [`DecomposeRunner`] takes one task and either a caller-supplied
//! [`DecompositionPlan`] or a planner target. In planner mode it sends one
//! [`build_decomposition_prompt_with_limits`] step and reads the reply with
//! [`parse_decomposition`]. Either way the plan is checked with
//! [`DecompositionPlan::validate_with_limits`] before any subtask runs, so an
//! empty, oversized, cyclic, or otherwise invalid plan fails closed with zero
//! subtask steps.
//!
//! Subtasks run layer by layer. Subtasks in one layer run concurrently up to a
//! bounded limit and are reported in subtask-name order. A subtask prompt
//! includes bounded output from each direct dependency. Call
//! [`DecomposeRequest::with_dependency_context`] with `false` to keep every
//! subtask on its own instructions. When any subtask in a layer fails,
//! later layers do not start and their subtasks are reported as skipped. When
//! every layer succeeds and a synthesizer target is set, one more step sends
//! [`build_merge_prompt`] and its reply becomes
//! [`DecomposeReport::merged_output`].
//!
//! Every step goes through a [`DecomposeStepExecutor`].
//! [`ServiceDecomposeExecutor`] sends each step through
//! [`VyaneService::dispatch`]; tests and embedders can supply their own.
//! Ordinary dispatch, broadcast, and routing never start a decomposition.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use serde::Serialize;
use vyane_core::{CancellationToken, RunStatus, Sandbox};
use vyane_router::{
    DecompositionLimits, DecompositionPlan, Subtask, build_decomposition_prompt_with_limits,
    build_merge_prompt, parse_decomposition,
};

use crate::{DispatchParams, VyaneService};

/// Maximum UTF-8 bytes accepted for the original task.
pub const MAX_DECOMPOSE_TASK_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 bytes accepted for one target selector.
pub const MAX_DECOMPOSE_TARGET_BYTES: usize = 128;

/// Maximum UTF-8 bytes accepted from one step reply.
pub const MAX_DECOMPOSE_STEP_OUTPUT_BYTES: usize = 64 * 1024;

/// Subtasks allowed in flight at once when the request does not set a limit.
pub const DEFAULT_DECOMPOSE_CONCURRENCY: usize = 4;

/// Largest in-layer concurrency the runner accepts.
pub const MAX_DECOMPOSE_CONCURRENCY: usize = 8;

/// Per-step dispatch timeout used by [`ServiceDecomposeExecutor`] by default.
pub const DEFAULT_DECOMPOSE_STEP_TIMEOUT_SECS: u64 = 300;

/// Largest per-step dispatch timeout [`ServiceDecomposeExecutor`] accepts.
pub const MAX_DECOMPOSE_STEP_TIMEOUT_SECS: u64 = 1_800;

/// Maximum UTF-8 bytes of one upstream output copied into a dependent prompt.
pub const MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES: usize = 8 * 1024;

/// Maximum UTF-8 bytes of the dependency-context section appended to a
/// subtask prompt. The subtask's own instructions are not counted.
pub const MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES: usize = 24 * 1024;

const DEPENDENCY_SECTION_HEADER: &str = "\n\n## Results from earlier subtasks\n";
const DEPENDENCY_FULL_TRAILER: &str = "\n";
const DEPENDENCY_TRUNCATED_TRAILER: &str = "\n[truncated]\n";

const _: () = {
    assert!(DEFAULT_DECOMPOSE_CONCURRENCY >= 1);
    assert!(DEFAULT_DECOMPOSE_CONCURRENCY <= MAX_DECOMPOSE_CONCURRENCY);
    assert!(DEFAULT_DECOMPOSE_STEP_TIMEOUT_SECS >= 1);
    assert!(DEFAULT_DECOMPOSE_STEP_TIMEOUT_SECS <= MAX_DECOMPOSE_STEP_TIMEOUT_SECS);
    assert!(MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES >= 1);
    assert!(
        MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
            >= MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES + DEPENDENCY_SECTION_HEADER.len() + 64
    );
};

/// Why a decomposition request was rejected before any step ran.
///
/// Messages name the rule, never the rejected text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecomposeRequestError {
    /// The task was empty after trimming.
    #[error("decomposition task is empty")]
    EmptyTask,
    /// The task exceeded [`MAX_DECOMPOSE_TASK_BYTES`].
    #[error("decomposition task is too long")]
    TaskTooLong,
    /// A target selector was empty, too long, or contained whitespace or a
    /// control character.
    #[error("decomposition target is empty or not allowed")]
    InvalidTarget,
    /// Concurrency was zero or greater than [`MAX_DECOMPOSE_CONCURRENCY`].
    #[error("decomposition concurrency must be from 1 through 8")]
    InvalidConcurrency,
    /// The planner subtask cap was zero or above the default validation cap.
    #[error("planner subtask cap must be from 1 through 16")]
    InvalidMaxSubtasks,
    /// The service adapter timeout was outside its accepted range.
    #[error("decomposition step timeout must be from 1 through 1800 seconds")]
    InvalidTimeout,
}

impl DecomposeRequestError {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyTask => "empty_task",
            Self::TaskTooLong => "task_too_long",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidConcurrency => "invalid_concurrency",
            Self::InvalidMaxSubtasks => "invalid_max_subtasks",
            Self::InvalidTimeout => "invalid_timeout",
        }
    }
}

/// Why one step did not return usable text.
///
/// Implementations must not carry reply text, prompts, or executor messages
/// in this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DecomposeStepFault {
    /// The executor could not obtain a reply.
    #[error("decomposition step target is unavailable")]
    Unavailable,
    /// The reply was missing, empty, or larger than
    /// [`MAX_DECOMPOSE_STEP_OUTPUT_BYTES`].
    #[error("decomposition step returned unusable output")]
    UnusableOutput,
    /// The caller cancelled this step.
    #[error("decomposition step was cancelled")]
    Cancelled,
}

impl DecomposeStepFault {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::UnusableOutput => "unusable_output",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Failure that stops a decomposition before any subtask result exists.
///
/// No variant carries task text, plan text, subtask names, or reply text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecomposeError {
    /// The request missed a bound.
    #[error(transparent)]
    Request(#[from] DecomposeRequestError),
    /// The plan failed strict validation. `code` is the stable category token
    /// from [`vyane_router::DecompositionValidationError::as_str`].
    #[error("decomposition plan is invalid ({code})")]
    InvalidPlan {
        /// Static validation category.
        code: &'static str,
    },
    /// The planner step failed.
    #[error("decomposition planner failed ({})", .0.as_str())]
    Planner(DecomposeStepFault),
    /// The caller cancelled before any subtask started.
    #[error("decomposition was cancelled")]
    Cancelled,
}

impl DecomposeError {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request(error) => error.as_str(),
            Self::InvalidPlan { .. } => "invalid_plan",
            Self::Planner(_) => "planner_failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A checked dispatch selector: a profile name or a `provider/model` pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DecomposeTarget(String);

impl DecomposeTarget {
    /// Check and wrap a selector.
    ///
    /// # Errors
    ///
    /// Returns [`DecomposeRequestError::InvalidTarget`] when the selector is
    /// empty, longer than [`MAX_DECOMPOSE_TARGET_BYTES`], or contains
    /// whitespace or a control character.
    pub fn new(selector: impl Into<String>) -> Result<Self, DecomposeRequestError> {
        let selector = selector.into();
        if selector.is_empty()
            || selector.len() > MAX_DECOMPOSE_TARGET_BYTES
            || selector
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(DecomposeRequestError::InvalidTarget);
        }
        Ok(Self(selector))
    }

    /// The selector text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DecomposeTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Where the plan came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DecomposePlanSource {
    /// The caller supplied the plan.
    Provided,
    /// A planner step produced the plan.
    Planner,
}

impl DecomposePlanSource {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provided => "provided",
            Self::Planner => "planner",
        }
    }
}

#[derive(Clone)]
enum PlanMode {
    Provided(DecompositionPlan),
    Planner {
        target: DecomposeTarget,
        /// `Some` replaces `limits.max_subtasks` in the planner prompt only.
        /// `None` keeps the subtask ceiling from [`DecomposeRequest`] limits.
        max_subtasks: Option<usize>,
    },
}

/// One decomposition request. Build it with [`Self::with_plan`] or
/// [`Self::with_planner`], then adjust it with the `with_*` methods.
///
/// [`DecomposeRunner::run`] checks every bound before the first step.
/// `Debug` reports sizes and targets, never the task or plan text.
#[derive(Clone)]
pub struct DecomposeRequest {
    task: String,
    mode: PlanMode,
    worker: DecomposeTarget,
    provider_targets: BTreeMap<String, DecomposeTarget>,
    synthesizer: Option<DecomposeTarget>,
    limits: DecompositionLimits,
    max_concurrency: usize,
    dependency_context: bool,
}

impl DecomposeRequest {
    /// Run a caller-supplied plan. No planner step is sent.
    ///
    /// `task` is the original task; it is only used in the merge prompt.
    /// Every subtask runs on `worker` unless [`Self::with_provider_target`]
    /// maps its provider hint elsewhere.
    #[must_use]
    pub fn with_plan(
        task: impl Into<String>,
        plan: DecompositionPlan,
        worker: DecomposeTarget,
    ) -> Self {
        Self::new(task.into(), PlanMode::Provided(plan), worker)
    }

    /// Ask `planner` for a plan with one
    /// [`build_decomposition_prompt_with_limits`] step.
    ///
    /// The prompt receives the request limits, so a custom `max_subtasks` and
    /// `max_layers` are the ceilings the planner is asked to respect.
    /// [`Self::with_planner_max_subtasks`] replaces only `max_subtasks` in
    /// that prompt.
    #[must_use]
    pub fn with_planner(
        task: impl Into<String>,
        planner: DecomposeTarget,
        worker: DecomposeTarget,
    ) -> Self {
        Self::new(
            task.into(),
            PlanMode::Planner {
                target: planner,
                max_subtasks: None,
            },
            worker,
        )
    }

    fn new(task: String, mode: PlanMode, worker: DecomposeTarget) -> Self {
        Self {
            task,
            mode,
            worker,
            provider_targets: BTreeMap::new(),
            synthesizer: None,
            limits: DecompositionLimits::default(),
            max_concurrency: DEFAULT_DECOMPOSE_CONCURRENCY,
            dependency_context: true,
        }
    }

    /// Send one merge step to `target` after every subtask succeeds.
    #[must_use]
    pub fn with_synthesizer(mut self, target: DecomposeTarget) -> Self {
        self.synthesizer = Some(target);
        self
    }

    /// Run subtasks whose provider hint equals `provider` on `target`.
    ///
    /// Hints without a mapping run on the worker target, so a plan can never
    /// pick an arbitrary selector.
    #[must_use]
    pub fn with_provider_target(
        mut self,
        provider: impl Into<String>,
        target: DecomposeTarget,
    ) -> Self {
        self.provider_targets.insert(provider.into(), target);
        self
    }

    /// Replace the validation limits.
    ///
    /// In planner mode the same limits are copied into the planner prompt.
    /// [`Self::with_planner_max_subtasks`] still replaces `max_subtasks` in
    /// that prompt only; validation keeps the value stored here.
    #[must_use]
    pub fn with_limits(mut self, limits: DecompositionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Append direct dependency outputs to each subtask prompt when `enabled`.
    ///
    /// The default is `true`. Pass `false` to give every subtask exactly its
    /// own instructions. A root subtask and a subtask with no `depends_on`
    /// receive exactly their own instructions either way. The synthesizer
    /// prompt is not affected.
    ///
    /// Declared dependency names are deduplicated and ordered by bytewise
    /// name (`left` before `right` even when declared in the other order).
    /// Only those direct dependencies are included; sibling and transitive
    /// outputs are left out. Each output is cut to
    /// [`MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES`] on a UTF-8 character
    /// boundary, and the appended section is cut to
    /// [`MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES`]. Earlier names are kept
    /// first. A shortened output is marked `[truncated]`. A dependency is
    /// omitted when the remaining budget cannot hold any of its text, so the
    /// section never gains a truncation marker with an empty body.
    #[must_use]
    pub fn with_dependency_context(mut self, enabled: bool) -> Self {
        self.dependency_context = enabled;
        self
    }

    /// Replace the in-layer concurrency limit. Checked when the request runs.
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency;
        self
    }

    /// Replace the subtask cap asked of the planner. Ignored for a supplied
    /// plan. Checked when the request runs.
    ///
    /// This replaces `max_subtasks` in the planner prompt only. Validation
    /// still uses the limits from [`Self::with_limits`].
    #[must_use]
    pub fn with_planner_max_subtasks(mut self, max_subtasks: usize) -> Self {
        if let PlanMode::Planner {
            max_subtasks: current,
            ..
        } = &mut self.mode
        {
            *current = Some(max_subtasks);
        }
        self
    }

    fn check(&self) -> Result<(), DecomposeRequestError> {
        if self.task.trim().is_empty() {
            return Err(DecomposeRequestError::EmptyTask);
        }
        if self.task.len() > MAX_DECOMPOSE_TASK_BYTES {
            return Err(DecomposeRequestError::TaskTooLong);
        }
        if !(1..=MAX_DECOMPOSE_CONCURRENCY).contains(&self.max_concurrency) {
            return Err(DecomposeRequestError::InvalidConcurrency);
        }
        if let PlanMode::Planner {
            max_subtasks: Some(max_subtasks),
            ..
        } = &self.mode
            && !(1..=DecompositionLimits::DEFAULT_MAX_SUBTASKS).contains(max_subtasks)
        {
            return Err(DecomposeRequestError::InvalidMaxSubtasks);
        }
        Ok(())
    }

    fn target_for(&self, subtask: &Subtask) -> DecomposeTarget {
        self.provider_targets
            .get(&subtask.provider)
            .unwrap_or(&self.worker)
            .clone()
    }
}

impl fmt::Debug for DecomposeRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("DecomposeRequest");
        debug.field("task_bytes", &self.task.len());
        match &self.mode {
            PlanMode::Provided(plan) => {
                debug.field("plan_subtasks", &plan.subtasks.len());
            }
            PlanMode::Planner {
                target,
                max_subtasks,
            } => {
                debug.field("planner", target).field(
                    "planner_max_subtasks",
                    &max_subtasks.unwrap_or(self.limits.max_subtasks),
                );
            }
        }
        debug
            .field("worker", &self.worker)
            .field("provider_targets", &self.provider_targets.len())
            .field("synthesizer", &self.synthesizer)
            .field("limits", &self.limits)
            .field("max_concurrency", &self.max_concurrency)
            .field("dependency_context", &self.dependency_context)
            .finish()
    }
}

/// What kind of step the executor is asked to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DecomposeStepKind {
    /// The planner step in planner mode.
    Plan,
    /// One subtask.
    Subtask,
    /// The merge step after every subtask succeeded.
    Merge,
}

impl DecomposeStepKind {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Subtask => "subtask",
            Self::Merge => "merge",
        }
    }
}

/// One step handed to a [`DecomposeStepExecutor`].
///
/// `Debug` reports the prompt size, never the prompt.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecomposeStep {
    /// Step kind.
    pub kind: DecomposeStepKind,
    /// Validated subtask name for a subtask step.
    pub subtask: Option<String>,
    /// Zero-based execution layer for a subtask step.
    pub layer: Option<usize>,
    /// Target to run the step on.
    pub target: DecomposeTarget,
    /// Full prompt for the step.
    pub prompt: String,
}

impl fmt::Debug for DecomposeStep {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeStep")
            .field("kind", &self.kind)
            .field("subtask", &self.subtask)
            .field("layer", &self.layer)
            .field("target", &self.target)
            .field("prompt_bytes", &self.prompt.len())
            .finish()
    }
}

/// Runs one step and returns its reply text.
#[async_trait]
pub trait DecomposeStepExecutor: Send + Sync {
    /// Run one step.
    ///
    /// # Errors
    ///
    /// Returns a [`DecomposeStepFault`] when no usable reply exists. The
    /// fault must not carry reply text or prompt text.
    async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault>;
}

/// Result of one subtask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "fault", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SubtaskStatus {
    /// The step returned usable text.
    Succeeded,
    /// The step failed.
    Failed(DecomposeStepFault),
    /// The step never started: an earlier layer failed or the caller cancelled.
    Skipped,
}

impl SubtaskStatus {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed(_) => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// One subtask in the report. The subtask instructions are not copied here.
///
/// `Debug` reports the output size, never the output.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SubtaskOutcome {
    /// Validated subtask name.
    pub name: String,
    /// Zero-based execution layer.
    pub layer: usize,
    /// Target the subtask ran on, or would have run on.
    pub target: DecomposeTarget,
    /// Result.
    pub status: SubtaskStatus,
    /// Reply text when [`SubtaskStatus::Succeeded`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

impl fmt::Debug for SubtaskOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SubtaskOutcome")
            .field("name", &self.name)
            .field("layer", &self.layer)
            .field("target", &self.target)
            .field("status", &self.status)
            .field("output_bytes", &self.output.as_ref().map(String::len))
            .finish()
    }
}

/// How the decomposition ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DecomposeStatus {
    /// Every subtask succeeded, and the merge step too when one was set.
    Completed,
    /// A subtask failed. Later layers did not start.
    SubtaskFailed,
    /// Every subtask succeeded but the merge step failed.
    SynthesisFailed,
    /// The caller cancelled after subtasks began.
    Cancelled,
}

impl DecomposeStatus {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::SubtaskFailed => "subtask_failed",
            Self::SynthesisFailed => "synthesis_failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Result of a validated decomposition.
///
/// `Debug` reports the merged output size, never the merged output.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DecomposeReport {
    /// How the run ended.
    pub status: DecomposeStatus,
    /// Where the plan came from.
    pub plan_source: DecomposePlanSource,
    /// Validated layers, each in subtask-name order.
    pub layers: Vec<Vec<String>>,
    /// Layers in which every subtask succeeded.
    pub completed_layers: usize,
    /// Every subtask in layer order, then name order, including skipped ones.
    pub subtasks: Vec<SubtaskOutcome>,
    /// Merge step fault when [`DecomposeStatus::SynthesisFailed`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthesis_fault: Option<DecomposeStepFault>,
    /// Merge step reply when a synthesizer was set and succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_output: Option<String>,
}

impl DecomposeReport {
    /// Names of subtasks that failed, in report order.
    pub fn failed_subtasks(&self) -> impl Iterator<Item = &str> {
        self.subtasks
            .iter()
            .filter(|outcome| matches!(outcome.status, SubtaskStatus::Failed(_)))
            .map(|outcome| outcome.name.as_str())
    }

    /// Name and output of each succeeded subtask, in report order.
    pub fn outputs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.subtasks.iter().filter_map(|outcome| {
            outcome
                .output
                .as_deref()
                .map(|output| (outcome.name.as_str(), output))
        })
    }
}

impl fmt::Debug for DecomposeReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeReport")
            .field("status", &self.status)
            .field("plan_source", &self.plan_source)
            .field("layers", &self.layers)
            .field("completed_layers", &self.completed_layers)
            .field("subtasks", &self.subtasks)
            .field("synthesis_fault", &self.synthesis_fault)
            .field(
                "merged_output_bytes",
                &self.merged_output.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Validates a plan and runs it layer by layer through a
/// [`DecomposeStepExecutor`].
pub struct DecomposeRunner<E> {
    executor: E,
}

impl<E> DecomposeRunner<E> {
    /// Wrap an executor. No step runs until [`Self::run`].
    #[must_use]
    pub const fn new(executor: E) -> Self {
        Self { executor }
    }
}

impl<E> fmt::Debug for DecomposeRunner<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeRunner")
            .finish_non_exhaustive()
    }
}

impl<E: DecomposeStepExecutor> DecomposeRunner<E> {
    /// Check `request`, obtain and validate the plan, then run it.
    ///
    /// `cancel` is checked before the planner step, before each layer, and
    /// before each subtask and merge step.
    ///
    /// # Errors
    ///
    /// Returns [`DecomposeError`] when the request misses a bound, the planner
    /// step fails, the plan fails validation, or the caller cancels before
    /// any subtask starts. In each case no subtask step has run. A subtask or
    /// merge failure is reported through [`DecomposeReport::status`].
    pub async fn run(
        &self,
        request: DecomposeRequest,
        cancel: CancellationToken,
    ) -> Result<DecomposeReport, DecomposeError> {
        request.check()?;
        if cancel.is_cancelled() {
            return Err(DecomposeError::Cancelled);
        }
        let (plan, plan_source) = match &request.mode {
            PlanMode::Provided(plan) => (plan.clone(), DecomposePlanSource::Provided),
            PlanMode::Planner {
                target,
                max_subtasks,
            } => {
                let mut limits = request.limits;
                if let Some(max_subtasks) = *max_subtasks {
                    limits.max_subtasks = max_subtasks;
                }
                let step = DecomposeStep {
                    kind: DecomposeStepKind::Plan,
                    subtask: None,
                    layer: None,
                    target: target.clone(),
                    prompt: build_decomposition_prompt_with_limits(&request.task, &limits),
                };
                let reply = self
                    .run_step(&step)
                    .await
                    .map_err(DecomposeError::Planner)?;
                (parse_decomposition(&reply), DecomposePlanSource::Planner)
            }
        };
        let layers = plan
            .validate_with_limits(&request.limits)
            .map_err(|error| DecomposeError::InvalidPlan {
                code: error.as_str(),
            })?;
        let layers: Vec<Vec<Subtask>> = layers
            .into_iter()
            .map(|mut layer| {
                layer.sort_by(|left, right| left.name.cmp(&right.name));
                layer
            })
            .collect();
        if cancel.is_cancelled() {
            return Err(DecomposeError::Cancelled);
        }
        Ok(self.execute(&request, plan_source, &layers, &cancel).await)
    }

    async fn execute(
        &self,
        request: &DecomposeRequest,
        plan_source: DecomposePlanSource,
        layers: &[Vec<Subtask>],
        cancel: &CancellationToken,
    ) -> DecomposeReport {
        let mut outputs: BTreeMap<String, String> = BTreeMap::new();
        let mut subtasks = Vec::new();
        let mut completed_layers = 0usize;
        let mut status = DecomposeStatus::Completed;

        for (index, layer) in layers.iter().enumerate() {
            if status != DecomposeStatus::Completed {
                subtasks.extend(skipped(request, index, layer));
                continue;
            }
            if cancel.is_cancelled() {
                status = DecomposeStatus::Cancelled;
                subtasks.extend(skipped(request, index, layer));
                continue;
            }
            let steps: Vec<DecomposeStep> = layer
                .iter()
                .map(|subtask| DecomposeStep {
                    kind: DecomposeStepKind::Subtask,
                    subtask: Some(subtask.name.clone()),
                    layer: Some(index),
                    target: request.target_for(subtask),
                    prompt: subtask_prompt(subtask, &outputs, request.dependency_context),
                })
                .collect();
            let results: Vec<Option<Result<String, DecomposeStepFault>>> = stream::iter(
                // Build the futures first: a closure-returned future in the
                // stream type keeps `run` from being provably `Send`.
                steps
                    .iter()
                    .map(|step| async move {
                        if cancel.is_cancelled() {
                            None
                        } else {
                            Some(self.run_step(step).await)
                        }
                    })
                    .collect::<Vec<_>>(),
            )
            .buffered(request.max_concurrency)
            .collect()
            .await;

            let mut layer_ok = true;
            for (step, result) in steps.into_iter().zip(results) {
                let name = step.subtask.unwrap_or_default();
                let (state, output) = match result {
                    Some(Ok(text)) => {
                        outputs.insert(name.clone(), text.clone());
                        (SubtaskStatus::Succeeded, Some(text))
                    }
                    Some(Err(fault)) => {
                        layer_ok = false;
                        if fault == DecomposeStepFault::Cancelled {
                            status = DecomposeStatus::Cancelled;
                        }
                        (SubtaskStatus::Failed(fault), None)
                    }
                    None => {
                        layer_ok = false;
                        status = DecomposeStatus::Cancelled;
                        (SubtaskStatus::Skipped, None)
                    }
                };
                subtasks.push(SubtaskOutcome {
                    name,
                    layer: index,
                    target: step.target,
                    status: state,
                    output,
                });
            }
            if layer_ok {
                completed_layers += 1;
            } else if status == DecomposeStatus::Completed {
                status = DecomposeStatus::SubtaskFailed;
            }
        }

        let mut synthesis_fault = None;
        let mut merged_output = None;
        if status == DecomposeStatus::Completed
            && let Some(target) = &request.synthesizer
        {
            if cancel.is_cancelled() {
                status = DecomposeStatus::Cancelled;
            } else {
                let step = DecomposeStep {
                    kind: DecomposeStepKind::Merge,
                    subtask: None,
                    layer: None,
                    target: target.clone(),
                    prompt: build_merge_prompt(
                        &request.task,
                        subtasks.iter().filter_map(|outcome| {
                            outcome
                                .output
                                .as_deref()
                                .map(|output| (outcome.name.as_str(), output))
                        }),
                    ),
                };
                match self.run_step(&step).await {
                    Ok(text) => merged_output = Some(text),
                    Err(DecomposeStepFault::Cancelled) => {
                        status = DecomposeStatus::Cancelled;
                        synthesis_fault = Some(DecomposeStepFault::Cancelled);
                    }
                    Err(fault) => {
                        status = DecomposeStatus::SynthesisFailed;
                        synthesis_fault = Some(fault);
                    }
                }
            }
        }

        DecomposeReport {
            status,
            plan_source,
            layers: layers
                .iter()
                .map(|layer| layer.iter().map(|subtask| subtask.name.clone()).collect())
                .collect(),
            completed_layers,
            subtasks,
            synthesis_fault,
            merged_output,
        }
    }

    async fn run_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
        let text = self.executor.execute_step(step).await?;
        if text.trim().is_empty() || text.len() > MAX_DECOMPOSE_STEP_OUTPUT_BYTES {
            return Err(DecomposeStepFault::UnusableOutput);
        }
        Ok(text)
    }
}

fn skipped<'a>(
    request: &'a DecomposeRequest,
    layer_index: usize,
    layer: &'a [Subtask],
) -> impl Iterator<Item = SubtaskOutcome> + 'a {
    layer.iter().map(move |subtask| SubtaskOutcome {
        name: subtask.name.clone(),
        layer: layer_index,
        target: request.target_for(subtask),
        status: SubtaskStatus::Skipped,
        output: None,
    })
}

/// Subtask instructions, plus each direct dependency's output when
/// `include_context` is set.
///
/// Dependencies are deduplicated and ordered by bytewise name. Each output
/// and the appended section are cut on a UTF-8 character boundary. Earlier
/// names are kept when the context budget runs out. A dependency whose text
/// does not fit in the remaining budget is left out, including when the only
/// bytes that fit are the truncation marker. With the switch off, or with no
/// dependencies, the result is exactly `subtask.task`.
fn subtask_prompt(
    subtask: &Subtask,
    outputs: &BTreeMap<String, String>,
    include_context: bool,
) -> String {
    if !include_context {
        return subtask.task.clone();
    }
    let dependencies: BTreeSet<&str> = subtask.depends_on.iter().map(String::as_str).collect();
    if dependencies.is_empty() {
        return subtask.task.clone();
    }
    let mut section = String::from(DEPENDENCY_SECTION_HEADER);
    let mut included = 0usize;
    for dependency in dependencies {
        let output = outputs.get(dependency).map(String::as_str).unwrap_or("");
        if !push_dependency_block(&mut section, dependency, output) {
            break;
        }
        included += 1;
    }
    if included == 0 {
        return subtask.task.clone();
    }
    let mut prompt = String::with_capacity(subtask.task.len() + section.len());
    prompt.push_str(&subtask.task);
    prompt.push_str(&section);
    prompt
}

fn push_dependency_block(section: &mut String, name: &str, output: &str) -> bool {
    let budget = MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES.saturating_sub(section.len());
    let Some(block) = dependency_block(name, output, budget) else {
        return false;
    };
    if block.len() > budget {
        return false;
    }
    section.push_str(&block);
    true
}

fn dependency_block(name: &str, output: &str, budget: usize) -> Option<String> {
    let header = format!("\n### {name}\n");
    if header.len().saturating_add(DEPENDENCY_FULL_TRAILER.len()) > budget {
        return None;
    }
    let capped = truncate_utf8(output, MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
    let full_len = header.len() + capped.len() + DEPENDENCY_FULL_TRAILER.len();
    if capped.len() == output.len() && full_len <= budget {
        let mut block = String::with_capacity(full_len);
        block.push_str(&header);
        block.push_str(capped);
        block.push_str(DEPENDENCY_FULL_TRAILER);
        return Some(block);
    }
    if header
        .len()
        .saturating_add(DEPENDENCY_TRUNCATED_TRAILER.len())
        > budget
    {
        return None;
    }
    let body_budget = budget - header.len() - DEPENDENCY_TRUNCATED_TRAILER.len();
    let body = truncate_utf8(
        output,
        body_budget.min(MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES),
    );
    // Header plus a truncation marker, with no copied text, is not a result.
    if body.is_empty() {
        return None;
    }
    let truncated = body.len() < output.len();
    let trailer = if truncated {
        DEPENDENCY_TRUNCATED_TRAILER
    } else {
        DEPENDENCY_FULL_TRAILER
    };
    let block_len = header.len() + body.len() + trailer.len();
    if block_len > budget {
        return None;
    }
    let mut block = String::with_capacity(block_len);
    block.push_str(&header);
    block.push_str(body);
    block.push_str(trailer);
    Some(block)
}

/// Shorten `text` to at most `max_bytes` without splitting a UTF-8 scalar.
fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if max_bytes >= text.len() {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Sends each step through [`VyaneService::dispatch`] with a read-only
/// sandbox and no system prompt.
///
/// The adapter reads only the run status and reply text. Dispatch errors are
/// dropped as values and never become part of [`DecomposeStepFault`].
pub struct ServiceDecomposeExecutor<'a> {
    service: &'a VyaneService,
    cancel: CancellationToken,
    timeout_secs: u64,
}

impl<'a> ServiceDecomposeExecutor<'a> {
    /// Build an adapter with [`DEFAULT_DECOMPOSE_STEP_TIMEOUT_SECS`].
    ///
    /// `cancel` should be the same token later passed to [`DecomposeRunner::run`].
    #[must_use]
    pub fn new(service: &'a VyaneService, cancel: CancellationToken) -> Self {
        Self {
            service,
            cancel,
            timeout_secs: DEFAULT_DECOMPOSE_STEP_TIMEOUT_SECS,
        }
    }

    /// Replace the per-step timeout. `timeout_secs` must be from 1 through
    /// [`MAX_DECOMPOSE_STEP_TIMEOUT_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`DecomposeRequestError::InvalidTimeout`] when the bound is missed.
    pub fn with_timeout(mut self, timeout_secs: u64) -> Result<Self, DecomposeRequestError> {
        if !(1..=MAX_DECOMPOSE_STEP_TIMEOUT_SECS).contains(&timeout_secs) {
            return Err(DecomposeRequestError::InvalidTimeout);
        }
        self.timeout_secs = timeout_secs;
        Ok(self)
    }
}

impl fmt::Debug for ServiceDecomposeExecutor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceDecomposeExecutor")
            .field("timeout_secs", &self.timeout_secs)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl DecomposeStepExecutor for ServiceDecomposeExecutor<'_> {
    async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
        if self.cancel.is_cancelled() {
            return Err(DecomposeStepFault::Cancelled);
        }
        let params = DispatchParams {
            task: step.prompt.clone(),
            target: step.target.as_str().to_owned(),
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            session: None,
            system: None,
            timeout_secs: Some(self.timeout_secs),
            labels: Vec::new(),
        };
        // Drop the error as a value. Its display text can quote the selector.
        let (status, output) = match self.service.dispatch(params, self.cancel.clone()).await {
            Ok(outcome) => (outcome.record.status, outcome.output),
            Err(error) => {
                drop(error);
                return Err(DecomposeStepFault::Unavailable);
            }
        };
        match status {
            RunStatus::Success => output.ok_or(DecomposeStepFault::UnusableOutput),
            RunStatus::Cancelled => Err(DecomposeStepFault::Cancelled),
            _ => Err(DecomposeStepFault::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use vyane_core::CancellationToken;
    use vyane_router::{DecompositionPlan, Subtask};

    use super::{
        DecomposeError, DecomposeReport, DecomposeRequest, DecomposeRequestError, DecomposeRunner,
        DecomposeStatus, DecomposeStep, DecomposeStepExecutor, DecomposeStepFault,
        DecomposeStepKind, DecomposeTarget, MAX_DECOMPOSE_STEP_TIMEOUT_SECS,
        ServiceDecomposeExecutor, SubtaskStatus, subtask_prompt,
    };
    use crate::{LoadedConfig, StoragePaths, VyaneService};

    const SECRET: &str = "sk-decompose-unit-secret-value";

    fn target(selector: &str) -> DecomposeTarget {
        DecomposeTarget::new(selector).expect("target")
    }

    /// Compile-time check: hosts that need `Send` futures, such as an MCP
    /// tool handler, can await the service-backed runner.
    fn service_run_future<'a>(
        runner: &'a DecomposeRunner<ServiceDecomposeExecutor<'a>>,
        request: DecomposeRequest,
        cancel: CancellationToken,
    ) -> impl std::future::Future<Output = Result<DecomposeReport, DecomposeError>> + Send + 'a
    {
        runner.run(request, cancel)
    }

    #[test]
    fn service_runner_future_is_send() {
        let _ = service_run_future;
    }

    #[test]
    fn targets_reject_whitespace_control_and_oversize() {
        assert!(DecomposeTarget::new("stub/model").is_ok());
        for bad in ["", " ", "a b", "a\nb", "a\u{7}b"] {
            assert_eq!(
                DecomposeTarget::new(bad),
                Err(DecomposeRequestError::InvalidTarget)
            );
        }
        assert!(DecomposeTarget::new("x".repeat(129)).is_err());
    }

    #[test]
    fn dependency_results_follow_the_task_in_name_order() {
        let mut subtask = Subtask::new("merge", "combine");
        subtask.depends_on = vec!["right".into(), "left".into(), "left".into()];
        let outputs = BTreeMap::from([
            ("left".to_owned(), "L".to_owned()),
            ("right".to_owned(), "R".to_owned()),
        ]);
        let prompt = subtask_prompt(&subtask, &outputs, true);
        assert_eq!(
            prompt,
            "combine\n\n## Results from earlier subtasks\n\n### left\nL\n\n### right\nR\n"
        );
        assert_eq!(subtask_prompt(&subtask, &outputs, false), "combine");
        assert_eq!(
            subtask_prompt(&Subtask::new("solo", "alone"), &outputs, true),
            "alone"
        );
    }

    #[test]
    fn dependency_context_truncates_on_a_char_boundary_without_panicking() {
        let output = "你".repeat(4_000);
        assert!(output.len() > super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
        assert!(!output.is_char_boundary(super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES));
        let cut = super::truncate_utf8(&output, super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
        assert!(output.is_char_boundary(cut.len()));
        assert!(cut.len() <= super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
        assert!(cut.len() + "你".len() > super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES);
        assert_eq!(super::truncate_utf8("🙂", 1), "");
        assert_eq!(super::truncate_utf8("🙂", 4), "🙂");

        let mut subtask = Subtask::new("join", "join");
        let mut outputs = BTreeMap::new();
        for name in ["a", "b", "c", "d", "e", "f"] {
            subtask.depends_on.push((*name).to_owned());
            outputs.insert((*name).to_owned(), output.clone());
        }
        let prompt = subtask_prompt(&subtask, &outputs, true);
        let section_len = prompt.len() - "join".len();
        assert!(section_len <= super::MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES);
        assert!(prompt.contains("[truncated]"));
        assert!(!prompt.contains(&output));
        assert!(!prompt.contains('\u{FFFD}'));
        assert!(prompt.contains("\n### a\n"));
        assert!(!prompt.contains("\n### f\n"));
    }

    /// Fill `a` and `b` to the per-output cap, then size `c` so `reserve_for_d`
    /// bytes remain under the context budget.
    fn budget_edge_fixture(reserve_for_d: usize) -> (Subtask, BTreeMap<String, String>, usize) {
        let max_out = super::MAX_DECOMPOSE_DEPENDENCY_OUTPUT_BYTES;
        let mut used = super::DEPENDENCY_SECTION_HEADER.len();
        let mut subtask = Subtask::new("join", "join");
        let mut outputs = BTreeMap::new();
        for name in ["a", "b"] {
            subtask.depends_on.push((*name).to_owned());
            outputs.insert((*name).to_owned(), "Z".repeat(max_out));
            used +=
                format!("\n### {name}\n").len() + max_out + super::DEPENDENCY_FULL_TRAILER.len();
        }
        let c_overhead = "\n### c\n".len() + super::DEPENDENCY_FULL_TRAILER.len();
        let c_room = super::MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
            .checked_sub(used + reserve_for_d)
            .expect("reserve fits in the context budget");
        let c_body = c_room.checked_sub(c_overhead).expect("c fits in one block");
        assert!(c_body >= 1 && c_body <= max_out);
        subtask.depends_on.push("c".to_owned());
        outputs.insert("c".to_owned(), "C".repeat(c_body));
        subtask.depends_on.push("d".to_owned());
        (subtask, outputs, c_body)
    }

    #[test]
    fn dependency_context_omits_a_marker_only_entry_at_the_budget_edge() {
        let header_d = "\n### d\n".len();
        let marker = super::DEPENDENCY_TRUNCATED_TRAILER.len();

        let (subtask, mut outputs, c_body) = budget_edge_fixture(header_d + marker);
        outputs.insert("d".to_owned(), "D".repeat(64));
        let prompt = subtask_prompt(&subtask, &outputs, true);
        assert!(prompt.contains("\n### a\n") && prompt.contains("\n### c\n"));
        assert!(prompt.contains(&"C".repeat(c_body)));
        assert!(!prompt.contains("\n### d\n"));
        assert!(!prompt.contains("[truncated]"));
        assert!(!prompt.contains(&"D".repeat(64)));
        assert_eq!(
            prompt.len() - "join".len() + header_d + marker,
            super::MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
        );

        // Two spare bytes cannot hold the next scalar.
        let (subtask, mut outputs, _) = budget_edge_fixture(header_d + marker + 2);
        outputs.insert("d".to_owned(), "你".repeat(8));
        let prompt = subtask_prompt(&subtask, &outputs, true);
        assert!(!prompt.contains("\n### d\n"));
        assert!(!prompt.contains("[truncated]"));
        assert!(!prompt.contains('你'));
        assert!(!prompt.contains('\u{FFFD}'));
        assert_eq!(
            prompt.len() - "join".len() + header_d + marker + 2,
            super::MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
        );

        // One full scalar still produces a shortened entry.
        let (subtask, mut outputs, _) = budget_edge_fixture(header_d + marker + "你".len());
        outputs.insert("d".to_owned(), "你".repeat(8));
        let prompt = subtask_prompt(&subtask, &outputs, true);
        let header = "\n### d\n";
        let start = prompt.find(header).expect("d header") + header.len();
        let marker_at = prompt[start..].find("\n[truncated]\n").expect("marker");
        assert_eq!(&prompt[start..start + marker_at], "你");
        assert!(!prompt.contains('\u{FFFD}'));
        assert_eq!(
            prompt.len() - "join".len(),
            super::MAX_DECOMPOSE_DEPENDENCY_CONTEXT_BYTES
        );
    }

    #[test]
    fn step_debug_hides_the_prompt() {
        let step = DecomposeStep {
            kind: DecomposeStepKind::Subtask,
            subtask: Some("one".into()),
            layer: Some(0),
            target: target("stub/model"),
            prompt: SECRET.to_owned(),
        };
        let rendered = format!("{step:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("prompt_bytes"));
    }

    struct Echo;

    #[async_trait::async_trait]
    impl DecomposeStepExecutor for Echo {
        async fn execute_step(&self, step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
            Ok(format!("done {}", step.subtask.as_deref().unwrap_or("-")))
        }
    }

    fn two_step_plan() -> DecompositionPlan {
        let mut second = Subtask::new("second", "step two");
        second.depends_on = vec!["first".into()];
        DecompositionPlan {
            should_decompose: true,
            subtasks: vec![Subtask::new("first", "step one"), second],
            raw_response: String::new(),
        }
    }

    #[tokio::test]
    async fn rejects_request_bounds_before_any_step() {
        let runner = DecomposeRunner::new(Echo);
        let cases = [
            (
                DecomposeRequest::with_plan("  ", two_step_plan(), target("w")),
                DecomposeRequestError::EmptyTask,
            ),
            (
                DecomposeRequest::with_plan(
                    "x".repeat(super::MAX_DECOMPOSE_TASK_BYTES + 1),
                    two_step_plan(),
                    target("w"),
                ),
                DecomposeRequestError::TaskTooLong,
            ),
            (
                DecomposeRequest::with_plan("t", two_step_plan(), target("w"))
                    .with_max_concurrency(0),
                DecomposeRequestError::InvalidConcurrency,
            ),
            (
                DecomposeRequest::with_plan("t", two_step_plan(), target("w"))
                    .with_max_concurrency(super::MAX_DECOMPOSE_CONCURRENCY + 1),
                DecomposeRequestError::InvalidConcurrency,
            ),
            (
                DecomposeRequest::with_planner("t", target("p"), target("w"))
                    .with_planner_max_subtasks(0),
                DecomposeRequestError::InvalidMaxSubtasks,
            ),
        ];
        for (request, expected) in cases {
            let error = runner
                .run(request, CancellationToken::new())
                .await
                .expect_err("bound");
            assert_eq!(error, DecomposeError::Request(expected));
        }
    }

    #[tokio::test]
    async fn cancelled_before_start_runs_nothing() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = DecomposeRunner::new(Echo)
            .run(
                DecomposeRequest::with_plan("t", two_step_plan(), target("w")),
                cancel,
            )
            .await
            .expect_err("cancelled");
        assert_eq!(error, DecomposeError::Cancelled);
    }

    #[tokio::test]
    async fn service_dispatch_failure_fails_closed_without_leaking() {
        let directory = tempfile::tempdir().expect("temp");
        let service = VyaneService::from_loaded_with_paths(
            LoadedConfig {
                config: vyane_config::ResolvedConfig::default(),
                files: Vec::new(),
                secrets: BTreeMap::new(),
            },
            StoragePaths::from_data_dir(directory.path()),
        )
        .expect("service");
        let cancel = CancellationToken::new();
        let mut plan = two_step_plan();
        plan.subtasks[0].task = SECRET.to_owned();
        let report = DecomposeRunner::new(ServiceDecomposeExecutor::new(&service, cancel.clone()))
            .run(
                DecomposeRequest::with_plan(SECRET, plan, target("missing/model"))
                    .with_synthesizer(target("missing/model")),
                cancel,
            )
            .await
            .expect("report");
        assert_eq!(report.status, DecomposeStatus::SubtaskFailed);
        assert_eq!(report.completed_layers, 0);
        assert_eq!(
            report.subtasks[0].status,
            SubtaskStatus::Failed(DecomposeStepFault::Unavailable)
        );
        assert_eq!(report.subtasks[1].status, SubtaskStatus::Skipped);
        assert!(report.merged_output.is_none());
        let rendered = format!("{report:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        let encoded = serde_json::to_string(&report).expect("json");
        assert!(!encoded.contains(SECRET), "{encoded}");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let early = ServiceDecomposeExecutor::new(&service, cancelled)
            .execute_step(&DecomposeStep {
                kind: DecomposeStepKind::Subtask,
                subtask: Some("one".into()),
                layer: Some(0),
                target: target("missing/model"),
                prompt: SECRET.to_owned(),
            })
            .await
            .expect_err("cancelled");
        assert_eq!(early, DecomposeStepFault::Cancelled);

        let executor = ServiceDecomposeExecutor::new(&service, CancellationToken::new());
        assert!(
            ServiceDecomposeExecutor::new(&service, CancellationToken::new())
                .with_timeout(0)
                .is_err()
        );
        assert!(
            ServiceDecomposeExecutor::new(&service, CancellationToken::new())
                .with_timeout(MAX_DECOMPOSE_STEP_TIMEOUT_SECS + 1)
                .is_err()
        );
        let bounded = executor
            .with_timeout(MAX_DECOMPOSE_STEP_TIMEOUT_SECS)
            .expect("max timeout");
        assert!(format!("{bounded:?}").contains("timeout_secs"));
    }
}
