//! `vyane decompose`: opt-in layered decomposition over the service runner.
//!
//! Every argument, the supplied plan, and the request bounds are checked
//! before configuration is read or runtime storage is opened. `--dry-run`
//! stops after that check and prints the layer preview. Messages name the
//! rule that failed and never quote the task, plan, or instructions.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use vyane_core::CancellationToken;
use vyane_router::{DecompositionLimits, DecompositionPlan, Subtask};
use vyane_service::{
    DEFAULT_DECOMPOSE_CONCURRENCY, DecomposeError, DecomposePlanSource, DecomposeReport,
    DecomposeRequest, DecomposeRunner, DecomposeStatus, DecomposeStep, DecomposeStepExecutor,
    DecomposeStepFault, DecomposeTarget, MAX_DECOMPOSE_CONCURRENCY, ServiceDecomposeExecutor,
    SubtaskOutcome, SubtaskStatus, VyaneService,
};

use crate::app::load_config;
use crate::cli::DecomposeArgs;

const DECOMPOSE_SCHEMA: &str = "vyane-decompose.v1";

/// Largest plan document accepted from `--plan-json` or `--plan-file`.
const MAX_PLAN_BYTES: usize = 1024 * 1024;

/// Task used in the merge prompt when a plan is supplied without a task.
const SUPPLIED_PLAN_TASK: &str = "Combine the results of the supplied decomposition plan.";

const DRY_RUN_NEEDS_PLAN: &str = "--dry-run requires --plan-json or --plan-file";
const TASK_REQUIRED: &str = "decompose requires a task unless a plan is supplied";
const PLAN_JSON_INVALID: &str = "decomposition plan JSON is not valid";
const PLAN_TOO_LARGE: &str = "decomposition plan JSON is too large";
const PLAN_FILE_UNREADABLE: &str = "decomposition plan file could not be read";
const MAX_SUBTASKS_RANGE: &str = "max subtasks must be from 1 through 16";
const MAX_LAYERS_RANGE: &str = "max layers must be from 1 through 8";
const MAX_CONCURRENCY_RANGE: &str = "max concurrency must be from 1 through 8";

pub async fn run(config: Option<PathBuf>, args: DecomposeArgs) -> Result<ExitCode> {
    let checked = match check(&args).await {
        Ok(checked) => checked,
        Err(message) => return fail_input(&message),
    };
    match checked {
        Checked::Preview(preview) => print_preview(&preview, args.json),
        Checked::Run(request) => run_service(config, *request, args.json).await,
    }
}

enum Checked {
    Preview(Preview),
    Run(Box<DecomposeRequest>),
}

/// Validated plan shape for `--dry-run`. Holds names and edges only.
struct Preview {
    layers: Vec<Vec<PreviewSubtask>>,
}

struct PreviewSubtask {
    name: String,
    provider: String,
    depends_on: Vec<String>,
}

/// Plan document accepted on the command line. `raw_response` is accepted so
/// a saved plan can be passed back, and then ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    #[serde(default, rename = "should_decompose")]
    _should_decompose: Option<bool>,
    subtasks: Vec<Subtask>,
    #[serde(default, rename = "raw_response")]
    _raw_response: Option<serde::de::IgnoredAny>,
}

async fn check(args: &DecomposeArgs) -> Result<Checked, String> {
    let limits = limits(args)?;
    let max_concurrency = bounded(
        args.max_concurrency,
        DEFAULT_DECOMPOSE_CONCURRENCY,
        MAX_DECOMPOSE_CONCURRENCY,
        MAX_CONCURRENCY_RANGE,
    )?;
    let plan = read_plan(args)?;
    if args.dry_run && plan.is_none() {
        return Err(DRY_RUN_NEEDS_PLAN.to_owned());
    }
    let target = optional_target(args.target.as_deref())?;
    let planner = optional_target(args.planner.as_deref())?;
    let synthesizer = optional_target(args.synthesizer.as_deref())?;

    let layers = match &plan {
        Some(plan) => Some(validate_plan(plan, &limits)?),
        None => None,
    };

    if args.dry_run {
        let layers = layers.unwrap_or_default();
        return Ok(Checked::Preview(Preview {
            layers: layers
                .into_iter()
                .map(|layer| {
                    layer
                        .into_iter()
                        .map(|subtask| PreviewSubtask {
                            name: subtask.name,
                            provider: subtask.provider,
                            depends_on: subtask
                                .depends_on
                                .into_iter()
                                .collect::<BTreeSet<_>>()
                                .into_iter()
                                .collect(),
                        })
                        .collect()
                })
                .collect(),
        }));
    }

    // clap requires --target outside --dry-run.
    let Some(worker) = target else {
        return Err("decompose requires --target".to_owned());
    };
    let mut request = match plan {
        Some(plan) => {
            let task = args
                .task
                .clone()
                .unwrap_or_else(|| SUPPLIED_PLAN_TASK.to_owned());
            DecomposeRequest::with_plan(task, plan, worker)
        }
        None => {
            let Some(task) = args.task.clone() else {
                return Err(TASK_REQUIRED.to_owned());
            };
            let planner = planner.unwrap_or_else(|| worker.clone());
            DecomposeRequest::with_planner(task, planner, worker)
                .with_planner_max_subtasks(limits.max_subtasks)
        }
    };
    request = request
        .with_limits(limits)
        .with_max_concurrency(max_concurrency)
        .with_dependency_context(!args.no_dependency_context);
    if let Some(synthesizer) = synthesizer {
        request = request.with_synthesizer(synthesizer);
    }
    check_request(&request).await?;
    Ok(Checked::Run(Box::new(request)))
}

fn limits(args: &DecomposeArgs) -> Result<DecompositionLimits, String> {
    let max_subtasks = bounded(
        args.max_subtasks,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        DecompositionLimits::DEFAULT_MAX_SUBTASKS,
        MAX_SUBTASKS_RANGE,
    )?;
    let max_layers = bounded(
        args.max_layers,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        DecompositionLimits::DEFAULT_MAX_LAYERS,
        MAX_LAYERS_RANGE,
    )?;
    Ok(DecompositionLimits::default()
        .with_max_subtasks(max_subtasks)
        .with_max_layers(max_layers))
}

/// `None` means `default`. Zero and values above `max` are rejected.
fn bounded(
    value: Option<usize>,
    default: usize,
    max: usize,
    message: &str,
) -> Result<usize, String> {
    match value {
        None => Ok(default),
        Some(value) if (1..=max).contains(&value) => Ok(value),
        Some(_) => Err(message.to_owned()),
    }
}

fn optional_target(selector: Option<&str>) -> Result<Option<DecomposeTarget>, String> {
    selector
        .map(|selector| {
            DecomposeTarget::new(selector).map_err(|error| DecomposeError::from(error).to_string())
        })
        .transpose()
}

fn read_plan(args: &DecomposeArgs) -> Result<Option<DecompositionPlan>, String> {
    let text = match (&args.plan_json, &args.plan_file) {
        (Some(json), _) => {
            if json.len() > MAX_PLAN_BYTES {
                return Err(PLAN_TOO_LARGE.to_owned());
            }
            json.clone()
        }
        (None, Some(path)) => read_plan_file(path)?,
        (None, None) => return Ok(None),
    };
    let input: PlanInput = serde_json::from_str(&text).map_err(|_| PLAN_JSON_INVALID.to_owned())?;
    Ok(Some(DecompositionPlan {
        should_decompose: true,
        subtasks: input.subtasks,
        raw_response: String::new(),
    }))
}

fn read_plan_file(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|_| PLAN_FILE_UNREADABLE.to_owned())?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(MAX_PLAN_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PLAN_FILE_UNREADABLE.to_owned())?;
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(PLAN_TOO_LARGE.to_owned());
    }
    String::from_utf8(bytes).map_err(|_| PLAN_JSON_INVALID.to_owned())
}

/// Strict validation with in-layer name order, matching the runner.
fn validate_plan(
    plan: &DecompositionPlan,
    limits: &DecompositionLimits,
) -> Result<Vec<Vec<Subtask>>, String> {
    let layers = plan.validate_with_limits(limits).map_err(|error| {
        DecomposeError::InvalidPlan {
            code: error.as_str(),
        }
        .to_string()
    })?;
    Ok(layers
        .into_iter()
        .map(|mut layer| {
            layer.sort_by(|left, right| left.name.cmp(&right.name));
            layer
        })
        .collect())
}

/// Ask the runner to check the request bounds. The token is already
/// cancelled, so no step can run: a valid request returns `Cancelled`.
async fn check_request(request: &DecomposeRequest) -> Result<(), String> {
    let cancel = CancellationToken::new();
    cancel.cancel();
    match DecomposeRunner::new(ClosedProbe)
        .run(request.clone(), cancel)
        .await
    {
        Err(DecomposeError::Request(error)) => Err(DecomposeError::from(error).to_string()),
        Ok(_) | Err(_) => Ok(()),
    }
}

struct ClosedProbe;

#[async_trait]
impl DecomposeStepExecutor for ClosedProbe {
    async fn execute_step(&self, _step: &DecomposeStep) -> Result<String, DecomposeStepFault> {
        Err(DecomposeStepFault::Cancelled)
    }
}

async fn run_service(
    config: Option<PathBuf>,
    request: DecomposeRequest,
    json: bool,
) -> Result<ExitCode> {
    // Every bound above passed. Configuration and storage open only here.
    let loaded = match load_config(config.as_deref()) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!(
                "{}",
                crate::output::format_config_error_line(&format!("{error:#}"))
            );
            return Ok(ExitCode::from(2));
        }
    };
    let service = match VyaneService::from_loaded(loaded) {
        Ok(service) => service,
        Err(error) => {
            eprintln!(
                "{}",
                crate::output::format_error_line(&format!("{error:#}"))
            );
            return Ok(ExitCode::from(1));
        }
    };
    let cancel = CancellationToken::new();
    let executor = ServiceDecomposeExecutor::new(&service, cancel.clone());
    match DecomposeRunner::new(executor).run(request, cancel).await {
        Ok(report) => print_report(&report, json),
        Err(error) => {
            eprintln!("{}", crate::output::format_error_line(&error.to_string()));
            Ok(ExitCode::from(1))
        }
    }
}

fn print_preview(preview: &Preview, json: bool) -> Result<ExitCode> {
    let subtask_count: usize = preview.layers.iter().map(Vec::len).sum();
    if json {
        let document = PreviewDocument {
            schema: DECOMPOSE_SCHEMA,
            mode: "dry_run",
            status: "valid",
            plan_source: DecomposePlanSource::Provided,
            subtask_count,
            layer_count: preview.layers.len(),
            layers: preview
                .layers
                .iter()
                .map(|layer| layer.iter().map(|subtask| subtask.name.as_str()).collect())
                .collect(),
            subtasks: preview
                .layers
                .iter()
                .enumerate()
                .flat_map(|(index, layer)| {
                    layer.iter().map(move |subtask| PreviewEntry {
                        name: &subtask.name,
                        layer: index,
                        provider: &subtask.provider,
                        depends_on: &subtask.depends_on,
                    })
                })
                .collect(),
        };
        let body = serde_json::to_string_pretty(&document).context("write decompose JSON")?;
        println!("{body}");
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "plan: valid");
        let _ = writeln!(out, "subtasks: {subtask_count}");
        let _ = writeln!(out, "layers: {}", preview.layers.len());
        for (index, layer) in preview.layers.iter().enumerate() {
            let names: Vec<&str> = layer.iter().map(|subtask| subtask.name.as_str()).collect();
            let _ = writeln!(out, "layer {index}: {}", names.join(", "));
        }
        print!("{out}");
    }
    Ok(ExitCode::SUCCESS)
}

fn print_report(report: &DecomposeReport, json: bool) -> Result<ExitCode> {
    if json {
        let document = ReportDocument {
            schema: DECOMPOSE_SCHEMA,
            mode: "run",
            status: report.status,
            plan_source: report.plan_source,
            layer_count: report.layers.len(),
            completed_layers: report.completed_layers,
            layers: &report.layers,
            subtasks: &report.subtasks,
            synthesis_fault: report.synthesis_fault,
            merged_output: report.merged_output.as_deref(),
        };
        let body = serde_json::to_string_pretty(&document).context("write decompose JSON")?;
        println!("{body}");
    } else {
        print!("{}", format_report(report));
    }
    Ok(if report.status == DecomposeStatus::Completed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn format_report(report: &DecomposeReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "status: {}", report.status.as_str());
    let _ = writeln!(out, "plan: {}", report.plan_source.as_str());
    let _ = writeln!(
        out,
        "layers: {} completed of {}",
        report.completed_layers,
        report.layers.len()
    );
    for outcome in &report.subtasks {
        let state = match outcome.status {
            SubtaskStatus::Failed(fault) => format!("failed ({})", fault.as_str()),
            status => status.as_str().to_owned(),
        };
        let _ = writeln!(
            out,
            "layer {} {} {} on {}",
            outcome.layer, outcome.name, state, outcome.target
        );
    }
    if let Some(fault) = report.synthesis_fault {
        let _ = writeln!(out, "merge failed ({})", fault.as_str());
    }
    match &report.merged_output {
        Some(merged) => {
            let _ = writeln!(out, "\n## merged");
            let _ = writeln!(out, "{}", merged.trim_end());
        }
        None => {
            for (name, output) in report.outputs() {
                let _ = writeln!(out, "\n## {name}");
                let _ = writeln!(out, "{}", output.trim_end());
            }
        }
    }
    out
}

fn fail_input(message: &str) -> Result<ExitCode> {
    eprintln!("{}", crate::output::format_error_line(message));
    Ok(ExitCode::from(2))
}

#[derive(Serialize)]
struct PreviewDocument<'a> {
    schema: &'static str,
    mode: &'static str,
    status: &'static str,
    plan_source: DecomposePlanSource,
    subtask_count: usize,
    layer_count: usize,
    layers: Vec<Vec<&'a str>>,
    subtasks: Vec<PreviewEntry<'a>>,
}

#[derive(Serialize)]
struct PreviewEntry<'a> {
    name: &'a str,
    layer: usize,
    provider: &'a str,
    depends_on: &'a [String],
}

#[derive(Serialize)]
struct ReportDocument<'a> {
    schema: &'static str,
    mode: &'static str,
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
}
