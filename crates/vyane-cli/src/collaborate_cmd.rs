//! `vyane collaborate`: opt-in bounded review, consensus, and debate over the
//! service collaboration runner.
//!
//! The task, the round limit, and the participant list are checked before
//! configuration is read. Each participant is then resolved from
//! configuration to exactly one direct HTTP target, and the
//! [`CollaborationSession`] is built in memory, before runtime storage is
//! opened or any model is called. `--dry-run` stops after that check.
//!
//! Messages name the rule that failed and never quote the task, a prompt, a
//! participant selector, a credential, an endpoint, or a local path.
//!
//! Exit codes: `0` converged, `1` stopped, round limit reached, or a failed
//! turn, `2` rejected input or configuration, `130` cancelled by Ctrl-C.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use serde::Serialize;
use vyane_core::{CancellationToken, Target};
use vyane_kernel::{
    CollaborationError, CollaborationLimits, CollaborationPattern, CollaborationSession,
    CollaborationStatus, RoundOutcome,
};
use vyane_service::{
    CollaborationRequest, CollaborationResult, CollaborationRunError, CollaborationRunner,
    LoadedConfig, MAX_COLLABORATION_TASK_BYTES, ServiceCollaborationExecutor, VyaneService,
    resolve_target_chain,
};

use crate::app::load_config;
use crate::cli::{CollaborateArgs, CollaboratePattern};

const COLLABORATE_SCHEMA: &str = "vyane-collaborate.v1";

const PARTICIPANT_FORM: &str = "collaboration participant must be provider/model";
const PARTICIPANT_UNRESOLVED: &str = "collaboration participant is not configured";

/// Exit code for a run cancelled by Ctrl-C.
const EXIT_CANCELLED: u8 = 130;

pub async fn run(config: Option<PathBuf>, args: CollaborateArgs) -> Result<ExitCode> {
    let shape = match check_arguments(&args) {
        Ok(shape) => shape,
        Err(message) => return fail_input(&message),
    };
    // Every argument-only rule passed. Configuration is read only here.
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
    let request = match resolve(&loaded, shape, &args) {
        Ok(request) => request,
        Err(message) => return fail_input(&message),
    };
    if args.dry_run {
        return print_preview(&request, args.json);
    }
    run_service(loaded, request, args.json).await
}

/// Argument-only shape: pattern, limits, and normalized `provider/model` pairs.
struct Shape {
    pattern: CollaborationPattern,
    limits: CollaborationLimits,
    participants: Vec<(String, String)>,
}

const fn pattern(value: CollaboratePattern) -> CollaborationPattern {
    match value {
        CollaboratePattern::Review => CollaborationPattern::Review,
        CollaboratePattern::Consensus => CollaborationPattern::Consensus,
        CollaboratePattern::Debate => CollaborationPattern::Debate,
    }
}

fn check_arguments(args: &CollaborateArgs) -> Result<Shape, String> {
    if args.task.trim().is_empty() {
        return Err(CollaborationRunError::EmptyTask.to_string());
    }
    if args.task.len() > MAX_COLLABORATION_TASK_BYTES {
        return Err(CollaborationRunError::TaskTooLong.to_string());
    }
    let pattern = pattern(args.pattern);
    let limits = CollaborationLimits {
        max_rounds: args.max_rounds,
        ..CollaborationLimits::default()
    };
    if let Err(error) = limits.validate() {
        return Err(run_error(map_session_error(error)));
    }
    let mut participants = Vec::with_capacity(args.participants.len());
    let mut seen = BTreeSet::new();
    for selector in &args.participants {
        let (provider, model) = parse_participant(selector).ok_or(PARTICIPANT_FORM)?;
        if !seen.insert((provider.to_owned(), model.to_owned())) {
            return Err(run_error(CollaborationRunError::InvalidParticipants {
                code: "duplicate_participant",
            }));
        }
        participants.push((provider.to_owned(), model.to_owned()));
    }
    if participants.len() < pattern.min_participants() {
        return Err(run_error(CollaborationRunError::InvalidParticipants {
            code: "too_few_participants",
        }));
    }
    if participants.len() > limits.max_participants {
        return Err(run_error(CollaborationRunError::InvalidParticipants {
            code: "too_many_participants",
        }));
    }
    Ok(Shape {
        pattern,
        limits,
        participants,
    })
}

/// Accept `provider/model` or `target:provider/model`. Profile names,
/// `profile:` selectors, and `auto` are rejected: a participant must be the
/// exact direct target the executor will dispatch.
fn parse_participant(selector: &str) -> Option<(&str, &str)> {
    let raw = selector.strip_prefix("target:").unwrap_or(selector);
    let (provider, model) = raw.split_once('/')?;
    let valid = |part: &str| !part.is_empty() && part.trim() == part;
    (valid(provider) && valid(model)).then_some((provider, model))
}

/// Resolve every participant and build the session in memory. The returned
/// request has the same participants and limits the session accepted.
fn resolve(
    loaded: &LoadedConfig,
    shape: Shape,
    args: &CollaborateArgs,
) -> Result<CollaborationRequest, String> {
    let mut targets = Vec::with_capacity(shape.participants.len());
    for (provider, model) in &shape.participants {
        targets.push(resolve_participant(loaded, provider, model).map_err(run_error)?);
    }
    // The session is the authority on participants and limits.
    CollaborationSession::new(shape.pattern, targets.clone(), shape.limits)
        .map_err(|error| run_error(map_session_error(error)))?;
    Ok(
        CollaborationRequest::new(args.task.clone(), shape.pattern, targets, shape.limits)
            .round_context(!args.no_round_context),
    )
}

/// Resolve one participant the same way the service executor will, and
/// require a single direct HTTP target with the same provider and model.
fn resolve_participant(
    loaded: &LoadedConfig,
    provider: &str,
    model: &str,
) -> Result<Target, CollaborationRunError> {
    let selector = format!("target:{provider}/{model}");
    let chain = match resolve_target_chain(loaded, &selector) {
        Ok(chain) => chain,
        // Drop the error as a value. Its text can quote config details.
        Err(error) => {
            drop(error);
            return Err(CollaborationRunError::Unavailable);
        }
    };
    let [bound] = chain.as_slice() else {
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

fn run_error(error: CollaborationRunError) -> String {
    match error {
        CollaborationRunError::Unavailable => PARTICIPANT_UNRESOLVED.to_owned(),
        other => other.to_string(),
    }
}

fn map_session_error(error: CollaborationError) -> CollaborationRunError {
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

async fn run_service(
    loaded: LoadedConfig,
    request: CollaborationRequest,
    json: bool,
) -> Result<ExitCode> {
    // Every rule above passed. Runtime storage opens only here.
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
    let ctrl_c = cancel.clone();
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            ctrl_c.cancel();
        }
    });
    let executor = ServiceCollaborationExecutor::new(&service, cancel.clone());
    let outcome = CollaborationRunner::new(executor)
        .run(&request, &cancel)
        .await;
    watcher.abort();
    match outcome {
        Ok(result) => print_report(&result, request.round_context, json),
        Err(CollaborationRunError::Cancelled) => {
            eprintln!(
                "{}",
                crate::output::format_error_line(&CollaborationRunError::Cancelled.to_string())
            );
            Ok(ExitCode::from(EXIT_CANCELLED))
        }
        Err(error) => {
            eprintln!("{}", crate::output::format_error_line(&error.to_string()));
            Ok(ExitCode::from(1))
        }
    }
}

fn label(target: &Target) -> String {
    format!("{}/{}", target.provider.as_str(), target.model.as_str())
}

fn participant_entries(targets: &[Target]) -> Vec<ParticipantEntry> {
    targets
        .iter()
        .map(|target| ParticipantEntry {
            provider: target.provider.as_str().to_owned(),
            model: target.model.as_str().to_owned(),
            protocol: target.protocol.as_str(),
        })
        .collect()
}

fn print_preview(request: &CollaborationRequest, json: bool) -> Result<ExitCode> {
    if json {
        let document = PreviewDocument {
            schema: COLLABORATE_SCHEMA,
            mode: "dry_run",
            status: "valid",
            pattern: request.pattern,
            max_rounds: request.limits.max_rounds,
            round_context: request.round_context,
            sandbox: "read_only",
            participants: participant_entries(&request.participants),
        };
        let body = serde_json::to_string_pretty(&document).context("write collaborate JSON")?;
        println!("{body}");
    } else {
        let mut out = String::new();
        let _ = writeln!(out, "collaboration: valid");
        let _ = writeln!(out, "pattern: {}", request.pattern.as_str());
        let _ = writeln!(out, "max rounds: {}", request.limits.max_rounds);
        let _ = writeln!(
            out,
            "round context: {}",
            if request.round_context { "on" } else { "off" }
        );
        let _ = writeln!(out, "sandbox: read-only");
        for target in &request.participants {
            let _ = writeln!(out, "participant: {}", label(target));
        }
        print!("{out}");
    }
    Ok(ExitCode::SUCCESS)
}

fn print_report(result: &CollaborationResult, round_context: bool, json: bool) -> Result<ExitCode> {
    if json {
        let document = ReportDocument {
            schema: COLLABORATE_SCHEMA,
            mode: "run",
            status: result.status,
            pattern: result.pattern,
            round_context,
            sandbox: "read_only",
            rounds_completed: result.rounds_completed,
            turns: result
                .outputs
                .iter()
                .map(|turn| TurnEntry {
                    round: turn.round,
                    participant: label(&turn.participant),
                    outcome: turn.outcome,
                    response: turn.response.as_str(),
                })
                .collect(),
        };
        let body = serde_json::to_string_pretty(&document).context("write collaborate JSON")?;
        println!("{body}");
    } else {
        print!("{}", format_report(result));
    }
    Ok(if result.status == CollaborationStatus::Converged {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn format_report(result: &CollaborationResult) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "status: {}", result.status.as_str());
    let _ = writeln!(out, "pattern: {}", result.pattern.as_str());
    let _ = writeln!(out, "rounds: {}", result.rounds_completed);
    for turn in &result.outputs {
        let _ = writeln!(
            out,
            "round {} {} {}",
            turn.round,
            label(&turn.participant),
            turn.outcome.as_str()
        );
    }
    for turn in &result.outputs {
        let _ = writeln!(
            out,
            "\n## round {} {}",
            turn.round,
            label(&turn.participant)
        );
        let _ = writeln!(out, "{}", turn.response.trim_end());
    }
    out
}

fn fail_input(message: &str) -> Result<ExitCode> {
    eprintln!("{}", crate::output::format_error_line(message));
    Ok(ExitCode::from(2))
}

#[derive(Serialize)]
struct ParticipantEntry {
    provider: String,
    model: String,
    protocol: &'static str,
}

#[derive(Serialize)]
struct PreviewDocument {
    schema: &'static str,
    mode: &'static str,
    status: &'static str,
    pattern: CollaborationPattern,
    max_rounds: u32,
    round_context: bool,
    sandbox: &'static str,
    participants: Vec<ParticipantEntry>,
}

#[derive(Serialize)]
struct ReportDocument<'a> {
    schema: &'static str,
    mode: &'static str,
    status: CollaborationStatus,
    pattern: CollaborationPattern,
    round_context: bool,
    sandbox: &'static str,
    rounds_completed: u32,
    turns: Vec<TurnEntry<'a>>,
}

#[derive(Serialize)]
struct TurnEntry<'a> {
    round: u32,
    participant: String,
    outcome: RoundOutcome,
    response: &'a str,
}

#[cfg(test)]
mod tests {
    use super::parse_participant;

    #[test]
    fn participant_must_be_provider_model() {
        assert_eq!(parse_participant("a/b"), Some(("a", "b")));
        assert_eq!(parse_participant("target:a/b"), Some(("a", "b")));
        assert_eq!(parse_participant("a/b/c"), Some(("a", "b/c")));
        for bad in [
            "", "a", "auto", "/b", "a/", " a/b", "a/b ", "target:", "target:a",
        ] {
            assert_eq!(parse_participant(bad), None, "{bad:?}");
        }
    }
}
