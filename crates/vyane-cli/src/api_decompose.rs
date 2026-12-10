//! `POST /v1/decompose`: authenticated, allowlisted, redacted layered
//! decomposition endpoint on `vyane serve`.
//!
//! Input parsing, strict plan validation, and `dry_run` previews run purely in
//! memory before touching `ApiState`, opening durable storage, or invoking any
//! model. Live execution delegates to [`DecomposeRunner`] with
//! [`ServiceDecomposeExecutor`], which freezes `Sandbox::ReadOnly`, no workdir,
//! no custom system prompt, no session, and `OwnerContext::single_user_local()`.

use std::collections::BTreeSet;
use std::fmt;

use axum::{
    Json,
    body::Bytes,
    extract::{RawQuery, State, rejection::BytesRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use vyane_core::CancellationToken;
use vyane_router::{DecompositionLimits, DecompositionPlan, Subtask};
use vyane_service::{
    DEFAULT_DECOMPOSE_CONCURRENCY, DecomposeError, DecomposePlanSource, DecomposeReport,
    DecomposeRequest, DecomposeRequestError, DecomposeRunner, DecomposeStatus, DecomposeStepFault,
    DecomposeTarget, MAX_DECOMPOSE_CONCURRENCY, MAX_DECOMPOSE_TARGET_BYTES,
    MAX_DECOMPOSE_TASK_BYTES, ServiceDecomposeExecutor, SubtaskOutcome, SubtaskStatus,
};

use crate::api::ApiState;

const DECOMPOSE_SCHEMA: &str = "vyane-decompose.v1";

/// Task used in the merge prompt when a plan is supplied without an explicit task.
const SUPPLIED_PLAN_TASK: &str = "Combine the results of the supplied decomposition plan.";

/// Request body for `POST /v1/decompose`.
///
/// Host paths, workdirs, sandbox levels, sessions, labels, owner overrides, and
/// custom system prompts are absent by construction (`deny_unknown_fields`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecomposeHttpRequest {
    /// Original task. Required unless `plan` is set. Used only in planner and
    /// merge prompts; never returned. Bounded to [`MAX_DECOMPOSE_TASK_BYTES`].
    #[serde(default)]
    pub task: Option<String>,
    /// Worker target for every subtask: a profile name or `provider/model`.
    /// Required unless `dry_run` is `true`.
    #[serde(default)]
    pub target: Option<String>,
    /// Planner target when no `plan` is supplied. Omitted means `target`.
    #[serde(default)]
    pub planner: Option<String>,
    /// Target for one merge step after every subtask succeeds.
    #[serde(default)]
    pub synthesizer: Option<String>,
    /// Caller-supplied plan. When set, no planner step runs.
    #[serde(default)]
    pub plan: Option<DecomposePlanRequest>,
    /// Validate `plan` and return the layer preview without calling any model
    /// or opening storage. Defaults to `false`. Requires `plan`.
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// Subtask cap, from 1 through 16. Omitted means 16.
    #[serde(default)]
    pub max_subtasks: Option<usize>,
    /// Dependency layer cap, from 1 through 8. Omitted means 8.
    #[serde(default)]
    pub max_layers: Option<usize>,
    /// Subtasks in flight at once within one layer, from 1 through 8.
    /// Omitted means 4.
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    /// Whether a subtask prompt includes bounded outputs of direct
    /// dependencies. Omitted means `true`.
    #[serde(default)]
    pub dependency_context: Option<bool>,
}

impl fmt::Debug for DecomposeHttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeHttpRequest")
            .field("task_bytes", &self.task.as_ref().map(String::len))
            .field("has_target", &self.target.is_some())
            .field("has_planner", &self.planner.is_some())
            .field("has_synthesizer", &self.synthesizer.is_some())
            .field("plan", &self.plan)
            .field("dry_run", &self.dry_run)
            .field("max_subtasks", &self.max_subtasks)
            .field("max_layers", &self.max_layers)
            .field("max_concurrency", &self.max_concurrency)
            .field("dependency_context", &self.dependency_context)
            .finish()
    }
}

/// Caller-supplied decomposition plan in `POST /v1/decompose`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecomposePlanRequest {
    /// Accepted so a saved plan can round-trip; ignored.
    #[serde(default)]
    pub should_decompose: Option<bool>,
    /// Subtasks to validate and run in dependency layers.
    pub subtasks: Vec<DecomposeSubtaskRequest>,
    /// Accepted so a saved plan can round-trip; bounded, ignored, and never returned.
    #[serde(default)]
    pub raw_response: Option<String>,
}

impl fmt::Debug for DecomposePlanRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposePlanRequest")
            .field("should_decompose", &self.should_decompose)
            .field("subtask_count", &self.subtasks.len())
            .field(
                "raw_response_bytes",
                &self.raw_response.as_ref().map(String::len),
            )
            .finish()
    }
}

/// One subtask entry in a caller-supplied plan.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecomposeSubtaskRequest {
    /// Short unique identifier referenced by `depends_on`.
    pub name: String,
    /// Subtask instructions. Never returned.
    pub task: String,
    /// Optional provider hint. Omitted means `"auto"`. Every subtask runs on `target`.
    #[serde(default)]
    pub provider: Option<String>,
    /// Upstream subtask names that must complete first.
    #[serde(default)]
    pub depends_on: Vec<String>,
}

impl fmt::Debug for DecomposeSubtaskRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeSubtaskRequest")
            .field("name_bytes", &self.name.len())
            .field("task_bytes", &self.task.len())
            .field("has_provider", &self.provider.is_some())
            .field("depends_on_count", &self.depends_on.len())
            .finish()
    }
}

/// Allowlisted `vyane-decompose.v1` response returned by `POST /v1/decompose`.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum DecomposeHttpResponse {
    Preview(DecomposePreviewResponse),
    Run(DecomposeRunResponse),
}

impl fmt::Debug for DecomposeHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Preview(preview) => preview.fmt(formatter),
            Self::Run(run) => run.fmt(formatter),
        }
    }
}

/// Redacted `dry_run` preview (`vyane-decompose.v1`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DecomposePreviewResponse {
    pub schema: &'static str,
    pub mode: &'static str,
    pub status: &'static str,
    pub plan_source: DecomposePlanSource,
    pub subtask_count: usize,
    pub layer_count: usize,
    pub layers: Vec<Vec<String>>,
    pub subtasks: Vec<DecomposePreviewSubtask>,
}

impl fmt::Debug for DecomposePreviewResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposePreviewResponse")
            .field("schema", &self.schema)
            .field("mode", &self.mode)
            .field("status", &self.status)
            .field("plan_source", &self.plan_source)
            .field("subtask_count", &self.subtask_count)
            .field("layer_count", &self.layer_count)
            .field("layers", &self.layers)
            .field("subtasks", &self.subtasks)
            .finish()
    }
}

/// One validated subtask entry in a `dry_run` preview. Subtask instructions are absent.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DecomposePreviewSubtask {
    pub name: String,
    pub layer: usize,
    pub provider: String,
    pub depends_on: Vec<String>,
}

impl fmt::Debug for DecomposePreviewSubtask {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposePreviewSubtask")
            .field("name", &self.name)
            .field("layer", &self.layer)
            .field("provider", &self.provider)
            .field("depends_on", &self.depends_on)
            .finish()
    }
}

/// Redacted live execution report (`vyane-decompose.v1`).
///
/// Raw `task`, subtask instructions, planner raw replies, paths, credentials,
/// and underlying dispatch error strings are excluded by construction.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DecomposeRunResponse {
    pub schema: &'static str,
    pub mode: &'static str,
    pub status: DecomposeStatus,
    pub plan_source: DecomposePlanSource,
    pub layer_count: usize,
    pub completed_layers: usize,
    pub layers: Vec<Vec<String>>,
    pub subtasks: Vec<DecomposeSubtaskView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthesis_fault: Option<DecomposeStepFault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged_output: Option<String>,
}

impl fmt::Debug for DecomposeRunResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeRunResponse")
            .field("schema", &self.schema)
            .field("mode", &self.mode)
            .field("status", &self.status)
            .field("plan_source", &self.plan_source)
            .field("layer_count", &self.layer_count)
            .field("completed_layers", &self.completed_layers)
            .field("layers", &self.layers)
            .field("subtasks", &self.subtasks)
            .field("synthesis_fault", &self.synthesis_fault)
            .field(
                "merged_output_bytes",
                &self.merged_output.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Allowlisted view of one executed or skipped subtask.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct DecomposeSubtaskView {
    pub name: String,
    pub layer: usize,
    pub target: String,
    pub status: SubtaskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

impl fmt::Debug for DecomposeSubtaskView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecomposeSubtaskView")
            .field("name", &self.name)
            .field("layer", &self.layer)
            .field("target", &self.target)
            .field("status", &self.status)
            .field("output_bytes", &self.output.as_ref().map(String::len))
            .finish()
    }
}

impl From<SubtaskOutcome> for DecomposeSubtaskView {
    fn from(outcome: SubtaskOutcome) -> Self {
        Self {
            name: outcome.name,
            layer: outcome.layer,
            target: outcome.target.as_str().to_owned(),
            status: outcome.status,
            output: outcome.output,
        }
    }
}

impl DecomposeHttpResponse {
    fn from_report(report: DecomposeReport) -> Self {
        let layer_count = report.layers.len();
        Self::Run(DecomposeRunResponse {
            schema: DECOMPOSE_SCHEMA,
            mode: "run",
            status: report.status,
            plan_source: report.plan_source,
            layer_count,
            completed_layers: report.completed_layers,
            layers: report.layers,
            subtasks: report
                .subtasks
                .into_iter()
                .map(DecomposeSubtaskView::from)
                .collect(),
            synthesis_fault: report.synthesis_fault,
            merged_output: report.merged_output,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct DecomposeErrorBody {
    code: &'static str,
    error: &'static str,
}

/// Static-only HTTP error for `POST /v1/decompose`.
///
/// Both `code` and `error` are `&'static str` so dynamic request values, raw
/// prompts, paths, and upstream messages cannot enter the error payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecomposeApiError {
    status: StatusCode,
    code: &'static str,
    error: &'static str,
}

impl DecomposeApiError {
    const fn bad_request(code: &'static str, error: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            error,
        }
    }

    const fn internal(code: &'static str, error: &'static str) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code,
            error,
        }
    }
}

impl IntoResponse for DecomposeApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(DecomposeErrorBody {
                code: self.code,
                error: self.error,
            }),
        )
            .into_response()
    }
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

enum CheckedDecompose {
    Preview(DecomposePreviewResponse),
    Run {
        request: Box<DecomposeRequest>,
        source: DecomposePlanSource,
    },
}

/// `POST /v1/decompose` — validate or execute an opt-in layered decomposition.
pub(crate) async fn decompose(
    State(state): State<ApiState>,
    RawQuery(query): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<DecomposeHttpResponse>, DecomposeApiError> {
    if query.is_some() {
        return Err(DecomposeApiError::bad_request(
            "invalid_request",
            "decompose does not accept query parameters",
        ));
    }
    let body = body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            DecomposeApiError {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                code: "payload_too_large",
                error: "request body exceeds size limit",
            }
        } else {
            DecomposeApiError::bad_request("invalid_request", "invalid decompose request")
        }
    })?;
    let request: DecomposeHttpRequest = serde_json::from_slice(&body).map_err(|_| {
        DecomposeApiError::bad_request("invalid_request", "invalid decompose request")
    })?;

    let (request, source) = match check_decompose_request(request)? {
        CheckedDecompose::Preview(preview) => {
            return Ok(Json(DecomposeHttpResponse::Preview(preview)));
        }
        CheckedDecompose::Run { request, source } => (request, source),
    };

    let cancel = CancellationToken::new();
    let _cancel_on_drop = CancelOnDrop(cancel.clone());
    let executor = ServiceDecomposeExecutor::new(state.decompose_service(), cancel.clone());
    let report = DecomposeRunner::new(executor)
        .run(*request, cancel)
        .await
        .map_err(|error| map_runner_error(error, source))?;
    Ok(Json(DecomposeHttpResponse::from_report(report)))
}

/// Validate every bound and any supplied plan purely in memory without opening
/// storage, resolving config, or invoking any model.
fn check_decompose_request(
    req: DecomposeHttpRequest,
) -> Result<CheckedDecompose, DecomposeApiError> {
    let max_subtasks = check_bound(
        req.max_subtasks,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        "invalid_max_subtasks",
        "max_subtasks must be from 1 through 16",
    )?;
    let max_layers = check_bound(
        req.max_layers,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        "invalid_max_layers",
        "max_layers must be from 1 through 8",
    )?;
    let max_concurrency = check_bound(
        req.max_concurrency,
        DEFAULT_DECOMPOSE_CONCURRENCY,
        MAX_DECOMPOSE_CONCURRENCY,
        "invalid_concurrency",
        "max_concurrency must be from 1 through 8",
    )?;
    let limits = DecompositionLimits::default()
        .with_max_subtasks(max_subtasks)
        .with_max_layers(max_layers);

    let target = parse_target(req.target)?;
    let planner = parse_target(req.planner)?;
    let synthesizer = parse_target(req.synthesizer)?;

    if let Some(task) = &req.task {
        if task.trim().is_empty() {
            return Err(map_request_error(DecomposeRequestError::EmptyTask));
        }
        if task.len() > MAX_DECOMPOSE_TASK_BYTES {
            return Err(map_request_error(DecomposeRequestError::TaskTooLong));
        }
    }

    let plan = req.plan.map(convert_plan).transpose()?;
    let layers = plan
        .as_ref()
        .map(|plan| validate_plan_layers(plan, &limits))
        .transpose()?;

    if req.dry_run.unwrap_or(false) {
        let Some(layers) = layers else {
            return Err(DecomposeApiError::bad_request(
                "missing_plan",
                "dry_run requires a plan",
            ));
        };
        return Ok(CheckedDecompose::Preview(build_preview(layers)));
    }

    let Some(worker) = target else {
        return Err(DecomposeApiError::bad_request(
            "missing_target",
            "decompose requires a target unless dry_run is true",
        ));
    };

    let (request, source) = match plan {
        Some(plan) => {
            let task = req.task.unwrap_or_else(|| SUPPLIED_PLAN_TASK.to_owned());
            (
                DecomposeRequest::with_plan(task, plan, worker),
                DecomposePlanSource::Provided,
            )
        }
        None => {
            let Some(task) = req.task else {
                return Err(DecomposeApiError::bad_request(
                    "empty_task",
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
        .with_dependency_context(req.dependency_context.unwrap_or(true));
    if let Some(synthesizer) = synthesizer {
        request = request.with_synthesizer(synthesizer);
    }

    Ok(CheckedDecompose::Run {
        request: Box::new(request),
        source,
    })
}

fn check_bound(
    value: Option<usize>,
    default: usize,
    max: usize,
    code: &'static str,
    message: &'static str,
) -> Result<usize, DecomposeApiError> {
    match value {
        None => Ok(default),
        Some(value) if (1..=max).contains(&value) => Ok(value),
        Some(_) => Err(DecomposeApiError::bad_request(code, message)),
    }
}

fn is_disallowed_identifier_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

fn parse_target(selector: Option<String>) -> Result<Option<DecomposeTarget>, DecomposeApiError> {
    selector
        .map(|selector| {
            if selector.chars().any(is_disallowed_identifier_char) {
                return Err(map_request_error(DecomposeRequestError::InvalidTarget));
            }
            DecomposeTarget::new(selector).map_err(map_request_error)
        })
        .transpose()
}

fn validate_provider_hint(provider: &str) -> Result<(), DecomposeApiError> {
    if provider.is_empty()
        || provider.len() > MAX_DECOMPOSE_TARGET_BYTES
        || provider
            .chars()
            .any(|ch| ch.is_whitespace() || is_disallowed_identifier_char(ch))
    {
        return Err(DecomposeApiError::bad_request(
            "invalid_provider",
            "decomposition subtask provider is empty or not allowed",
        ));
    }
    Ok(())
}

fn convert_plan(plan: DecomposePlanRequest) -> Result<DecompositionPlan, DecomposeApiError> {
    if plan
        .raw_response
        .as_ref()
        .is_some_and(|raw| raw.len() > MAX_DECOMPOSE_TASK_BYTES)
    {
        return Err(DecomposeApiError::bad_request(
            "invalid_plan",
            "decomposition plan raw_response is too long",
        ));
    }
    let mut subtasks = Vec::with_capacity(plan.subtasks.len());
    for subtask in plan.subtasks {
        let mut converted = Subtask::new(subtask.name, subtask.task);
        if let Some(provider) = subtask.provider {
            validate_provider_hint(&provider)?;
            converted.provider = provider;
        }
        converted.depends_on = subtask.depends_on;
        subtasks.push(converted);
    }
    Ok(DecompositionPlan {
        should_decompose: true,
        subtasks,
        raw_response: String::new(),
    })
}

fn validate_plan_layers(
    plan: &DecompositionPlan,
    limits: &DecompositionLimits,
) -> Result<Vec<Vec<Subtask>>, DecomposeApiError> {
    let layers = plan
        .validate_with_limits(limits)
        .map_err(|error| map_invalid_plan(error.as_str()))?;
    Ok(layers
        .into_iter()
        .map(|mut layer| {
            layer.sort_by(|left, right| left.name.cmp(&right.name));
            layer
        })
        .collect())
}

fn build_preview(layers: Vec<Vec<Subtask>>) -> DecomposePreviewResponse {
    let layer_count = layers.len();
    let names = layers
        .iter()
        .map(|layer| layer.iter().map(|subtask| subtask.name.clone()).collect())
        .collect();
    let subtasks: Vec<DecomposePreviewSubtask> = layers
        .into_iter()
        .enumerate()
        .flat_map(|(index, layer)| {
            layer.into_iter().map(move |subtask| {
                let depends_on = subtask
                    .depends_on
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                DecomposePreviewSubtask {
                    name: subtask.name,
                    layer: index,
                    provider: subtask.provider,
                    depends_on,
                }
            })
        })
        .collect();
    DecomposePreviewResponse {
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

fn map_invalid_plan(code: &str) -> DecomposeApiError {
    let (static_code, message) = match code {
        "empty_plan" => ("empty_plan", "decomposition plan is invalid (empty_plan)"),
        "too_many_subtasks" => (
            "too_many_subtasks",
            "decomposition plan is invalid (too_many_subtasks)",
        ),
        "too_many_layers" => (
            "too_many_layers",
            "decomposition plan is invalid (too_many_layers)",
        ),
        "empty_subtask_name" => (
            "empty_subtask_name",
            "decomposition plan is invalid (empty_subtask_name)",
        ),
        "subtask_name_too_long" => (
            "subtask_name_too_long",
            "decomposition plan is invalid (subtask_name_too_long)",
        ),
        "subtask_name_control_char" => (
            "subtask_name_control_char",
            "decomposition plan is invalid (subtask_name_control_char)",
        ),
        "duplicate_subtask_name" => (
            "duplicate_subtask_name",
            "decomposition plan is invalid (duplicate_subtask_name)",
        ),
        "empty_subtask_task" => (
            "empty_subtask_task",
            "decomposition plan is invalid (empty_subtask_task)",
        ),
        "subtask_task_too_long" => (
            "subtask_task_too_long",
            "decomposition plan is invalid (subtask_task_too_long)",
        ),
        "self_dependency" => (
            "self_dependency",
            "decomposition plan is invalid (self_dependency)",
        ),
        "too_many_dependencies" => (
            "too_many_dependencies",
            "decomposition plan is invalid (too_many_dependencies)",
        ),
        "unknown_dependency" => (
            "unknown_dependency",
            "decomposition plan is invalid (unknown_dependency)",
        ),
        "cyclic_dependency" => (
            "cyclic_dependency",
            "decomposition plan is invalid (cyclic_dependency)",
        ),
        _ => ("invalid_plan", "decomposition plan is invalid"),
    };
    DecomposeApiError::bad_request(static_code, message)
}

fn map_request_error(error: DecomposeRequestError) -> DecomposeApiError {
    let (code, message) = match error {
        DecomposeRequestError::EmptyTask => ("empty_task", "decomposition task is empty"),
        DecomposeRequestError::TaskTooLong => ("task_too_long", "decomposition task is too long"),
        DecomposeRequestError::InvalidTarget => (
            "invalid_target",
            "decomposition target is empty or not allowed",
        ),
        DecomposeRequestError::InvalidConcurrency => (
            "invalid_concurrency",
            "max_concurrency must be from 1 through 8",
        ),
        DecomposeRequestError::InvalidMaxSubtasks => (
            "invalid_max_subtasks",
            "max_subtasks must be from 1 through 16",
        ),
        _ => ("invalid_request", "decomposition request is invalid"),
    };
    DecomposeApiError::bad_request(code, message)
}

fn map_runner_error(error: DecomposeError, source: DecomposePlanSource) -> DecomposeApiError {
    match error {
        DecomposeError::Request(error) => map_request_error(error),
        DecomposeError::InvalidPlan { code } => match source {
            DecomposePlanSource::Provided => map_invalid_plan(code),
            _ => DecomposeApiError::internal(
                "invalid_planner_plan",
                "decomposition planner returned an invalid plan",
            ),
        },
        DecomposeError::Planner(DecomposeStepFault::Cancelled) | DecomposeError::Cancelled => {
            DecomposeApiError {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "cancelled",
                error: "decomposition was cancelled",
            }
        }
        DecomposeError::Planner(_) => {
            DecomposeApiError::internal("planner_failed", "decomposition planner failed")
        }
        _ => DecomposeApiError::internal("internal", "decomposition failed"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn provider_hint_rejects_bidi_and_format_controls() {
        assert!(validate_provider_hint("openai").is_ok());
        assert!(validate_provider_hint("模型").is_ok());
        for (label, provider) in [
            ("arabic letter mark", "oa\u{061C}i"),
            ("soft hyphen", "open\u{00AD}ai"),
            ("left to right mark", "oa\u{200E}i"),
            ("right to left override", "oa\u{202E}i"),
            ("left isolate", "oa\u{2066}i"),
            ("zero width space", "open\u{200B}ai"),
            ("byte order mark", "\u{FEFF}openai"),
        ] {
            let error = validate_provider_hint(provider).expect_err(label);
            assert_eq!(error.code, "invalid_provider", "{label}");
        }
    }

    #[test]
    fn debug_redacts_every_request_and_response_dto() {
        let request = DecomposeHttpRequest {
            task: Some("CANARY_RAW_TASK".into()),
            target: Some("CANARY_RAW_TARGET".into()),
            planner: Some("CANARY_RAW_PLANNER".into()),
            synthesizer: Some("CANARY_RAW_SYNTH".into()),
            plan: Some(DecomposePlanRequest {
                should_decompose: Some(true),
                subtasks: vec![DecomposeSubtaskRequest {
                    name: "CANARY_UNVALIDATED_NAME".into(),
                    task: "CANARY_SUBTASK_PROMPT".into(),
                    provider: Some("CANARY_PROVIDER".into()),
                    depends_on: vec!["CANARY_DEP".into()],
                }],
                raw_response: Some("CANARY_PLANNER_RAW_RESPONSE".into()),
            }),
            dry_run: Some(false),
            max_subtasks: Some(4),
            max_layers: Some(2),
            max_concurrency: Some(2),
            dependency_context: Some(true),
        };

        let request_debug = format!(
            "{:?} {:?} {:?}",
            request,
            request.plan.as_ref().unwrap(),
            request.plan.as_ref().unwrap().subtasks[0]
        );
        for canary in [
            "CANARY_RAW_TASK",
            "CANARY_RAW_TARGET",
            "CANARY_RAW_PLANNER",
            "CANARY_RAW_SYNTH",
            "CANARY_UNVALIDATED_NAME",
            "CANARY_SUBTASK_PROMPT",
            "CANARY_PROVIDER",
            "CANARY_DEP",
            "CANARY_PLANNER_RAW_RESPONSE",
        ] {
            assert!(
                !request_debug.contains(canary),
                "Debug leaked {canary}: {request_debug}"
            );
        }

        let response = DecomposeHttpResponse::Run(DecomposeRunResponse {
            schema: DECOMPOSE_SCHEMA,
            mode: "run",
            status: DecomposeStatus::Completed,
            plan_source: DecomposePlanSource::Provided,
            layer_count: 1,
            completed_layers: 1,
            layers: vec![vec!["step-a".into()]],
            subtasks: vec![DecomposeSubtaskView {
                name: "step-a".into(),
                layer: 0,
                target: "default".into(),
                status: SubtaskStatus::Succeeded,
                output: Some("CANARY_STEP_OUTPUT".into()),
            }],
            synthesis_fault: None,
            merged_output: Some("CANARY_MERGED_OUTPUT".into()),
        });
        let response_debug = format!("{response:?}");
        assert!(
            !response_debug.contains("CANARY_STEP_OUTPUT"),
            "{response_debug}"
        );
        assert!(
            !response_debug.contains("CANARY_MERGED_OUTPUT"),
            "{response_debug}"
        );
        assert!(response_debug.contains("output_bytes"));
        assert!(response_debug.contains("merged_output_bytes"));
    }

    #[test]
    fn cancel_on_drop_signals_cancellation_token() {
        let token = CancellationToken::new();
        assert!(!token.is_cancelled());
        {
            let _guard = CancelOnDrop(token.clone());
            assert!(!token.is_cancelled());
        }
        assert!(token.is_cancelled());
    }

    #[tokio::test]
    async fn router_enforces_body_size_cap_and_zero_storage_for_dry_run() {
        use tower::ServiceExt as _;
        use vyane_service::{LoadedConfig, StoragePaths, VyaneService};

        const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let data_dir = crate::test_support::private_tempdir();
        let task_dir = crate::test_support::private_tempdir();
        let service = VyaneService::from_loaded_with_paths(
            LoadedConfig {
                config: vyane_config::ResolvedConfig::default(),
                files: Vec::new(),
                secrets: std::collections::BTreeMap::new(),
            },
            StoragePaths::from_data_dir(data_dir.path()),
        )
        .unwrap();
        let app = crate::api::build_router_with_task_db(
            service,
            task_dir.path().join("tasks.sqlite3"),
            TOKEN,
        )
        .await
        .unwrap();

        // 1. Oversized body (> 16 MiB) is rejected with 413 and redacted JSON.
        let mut oversized = br#"{"task":""#.to_vec();
        oversized.extend(std::iter::repeat_n(b'a', 16 * 1024 * 1024 + 64));
        oversized.extend_from_slice(br#""}"#);
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::post("/v1/decompose")
                    .header("host", "127.0.0.1:9721")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(oversized))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "code": "payload_too_large",
                "error": "request body exceeds size limit"
            })
        );

        // 2. dry_run creates zero new storage files and mutates nothing in data_dir.
        let snapshot = |dir: &std::path::Path| {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    let meta = entry.metadata().unwrap();
                    (entry.file_name(), meta.len(), meta.modified().unwrap())
                })
                .collect();
            entries.sort();
            entries
        };
        // The service keeps its goal store resident. `oneshot` below consumes
        // the last router clone, and dropping the last handle checkpoints the
        // WAL into the main file. Hold another handle across both snapshots so
        // they compare only what the dry run itself does.
        let _resident_goal_store =
            vyane_goal::SqliteGoalStore::open(data_dir.path().join("goals.sqlite3")).unwrap();
        let before = snapshot(data_dir.path());
        assert!(!data_dir.path().join("ledger.jsonl").exists());
        assert!(!data_dir.path().join("sessions").exists());

        let dry_run = app
            .oneshot(
                axum::http::Request::post("/v1/decompose")
                    .header("host", "127.0.0.1:9721")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"plan":{"subtasks":[{"name":"a","task":"step a"}]},"dry_run":true}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dry_run.status(), StatusCode::OK);
        assert_eq!(
            snapshot(data_dir.path()),
            before,
            "dry_run must create or touch zero files in data_dir"
        );
        assert!(!data_dir.path().join("ledger.jsonl").exists());
        assert!(!data_dir.path().join("sessions").exists());
    }
}
