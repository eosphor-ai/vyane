//! Newline-delimited JSON events for `vyane dispatch --events ndjson`.
//!
//! Each event is one JSON object on its own stdout line. Every object carries
//! `schema` (the version token below) and `type`. The stream for one
//! invocation is:
//!
//! 1. exactly one `start` once the run has an id, or no `start` when the
//!    invocation is rejected before a run exists;
//! 2. zero or more `text_delta`, `reasoning_delta`, `tool_use` and
//!    `tool_result` events
//!    while the target runs (only on the streaming path);
//! 3. at most one `usage` event when the run reported token usage;
//! 4. exactly one terminal event: `result` when a run record exists (any
//!    status), or `error` when no run record exists.
//!
//! Consumers must ignore unknown `type` values and unknown fields. Removing or
//! renaming a field, or changing its meaning, requires a new schema version.

use std::io::Write as _;

use serde::Serialize;
use vyane_core::{AdapterTransport, Sandbox, Target, Usage};
use vyane_kernel::{
    CapabilityAdmissionDecision, CapabilityAdmissionError, CapabilityRejectionReason,
    DispatchOutcome, DispatchPersistence, StreamDispatchEvent,
};

/// Version token carried by every event line.
pub(crate) const DISPATCH_EVENTS_SCHEMA: &str = "vyane-dispatch-events.v1";

#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    schema: &'static str,
    #[serde(rename = "type")]
    kind: &'a str,
    #[serde(flatten)]
    body: T,
}

/// Write one event as one line and flush, so a reader sees it immediately.
/// A closed stdout (the consumer went away) is ignored: the run still
/// finishes and is recorded in the ledger.
fn emit<T: Serialize>(kind: &str, body: T) {
    let envelope = Envelope {
        schema: DISPATCH_EVENTS_SCHEMA,
        kind,
        body,
    };
    let Ok(line) = serde_json::to_string(&envelope) else {
        return;
    };
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{line}");
    let _ = handle.flush();
}

#[derive(Serialize)]
struct StartBody<'a> {
    run_id: &'a str,
    target: &'a Target,
    transport: AdapterTransport,
    sandbox: Sandbox,
    /// Number of targets in the failover chain; 1 means no failover.
    chain_length: usize,
    /// Native session handle the caller asked to resume, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    resume: Option<&'a str>,
}

pub(crate) struct StartEvent<'a> {
    pub run_id: &'a str,
    pub first: &'a vyane_core::BoundTarget,
    pub sandbox: Sandbox,
    pub chain_length: usize,
    pub resume: Option<&'a str>,
}

pub(crate) fn emit_start(start: StartEvent<'_>) {
    emit(
        "start",
        StartBody {
            run_id: start.run_id,
            target: &start.first.target,
            transport: start.first.transport,
            sandbox: start.sandbox,
            chain_length: start.chain_length,
            resume: start.resume,
        },
    );
}

#[derive(Serialize)]
struct TextBody<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct ToolUseBody<'a> {
    name: &'a str,
    summary: &'a str,
}

pub(crate) fn emit_stream_event(event: &StreamDispatchEvent) {
    match event {
        StreamDispatchEvent::Delta(text) => emit("text_delta", TextBody { text }),
        StreamDispatchEvent::ReasoningDelta(text) => emit("reasoning_delta", TextBody { text }),
        StreamDispatchEvent::ToolUse { name, summary } => {
            emit("tool_use", ToolUseBody { name, summary });
        }
        StreamDispatchEvent::ToolResult {
            name,
            summary,
            is_error,
        } => emit(
            "tool_result",
            ToolResultBody {
                name,
                summary,
                is_error: *is_error,
            },
        ),
    }
}

#[derive(Serialize)]
struct ToolResultBody<'a> {
    name: &'a str,
    summary: &'a str,
    is_error: bool,
}

#[derive(Serialize)]
struct ResultBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    routing: Option<vyane_service::RoutingReceipt>,
    run_id: &'a str,
    status: vyane_core::RunStatus,
    /// Convenience copy of `target.provider`, so a reader of the final line
    /// does not need to descend into `target`.
    provider: &'a str,
    /// Convenience copy of the effective model reported by the harness when
    /// present and non-empty, otherwise `target.model`.
    model: &'a str,
    target: &'a Target,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<&'a Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cost_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    attempts: usize,
    duration_ms: i64,
    persistence: DispatchPersistence,
    /// Native harness session id to pass back with `--resume`.
    #[serde(skip_serializing_if = "Option::is_none")]
    native_session_id: Option<&'a str>,
}

/// Resolve the top-level `model` convenience field of a terminal `result`
/// event: prefer the harness-reported `effective_model` when present and
/// non-empty, otherwise fall back to `target.model`.
fn result_model(record: &vyane_core::RunRecord) -> &str {
    record
        .effective_model
        .as_deref()
        .filter(|model| !model.is_empty())
        .unwrap_or(record.target.model.as_str())
}

fn result_body(outcome: &DispatchOutcome) -> ResultBody<'_> {
    let record = &outcome.record;
    ResultBody {
        routing: vyane_service::RoutingReceipt::from_record(record),
        run_id: &record.run_id,
        status: record.status,
        provider: record.target.provider.as_str(),
        model: result_model(record),
        target: &record.target,
        output: outcome.output.as_deref(),
        usage: record.usage.as_ref(),
        cost_usd: record.cost_usd,
        error: record.error.as_deref(),
        attempts: record.attempts.len(),
        duration_ms: (record.finished_at - record.started_at).num_milliseconds(),
        persistence: outcome.persistence,
        native_session_id: outcome.native_session_id.as_deref(),
    }
}

/// Emit the optional `usage` event followed by the terminal `result` event.
pub(crate) fn emit_outcome(outcome: &DispatchOutcome) {
    let record = &outcome.record;
    if let Some(usage) = record.usage.as_ref() {
        emit("usage", usage);
    }
    emit("result", result_body(outcome));
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    message: &'a str,
    /// The same text as `message`, under the field name a failed `result`
    /// uses, so a reader of the final line can check `error` either way.
    error: &'a str,
    /// Process exit status that follows this event.
    exit_code: u8,
    /// Only the kernel's closed reason code. The admission evidence can also
    /// carry paths and workdir identity, which must not appear in this event.
    #[serde(skip_serializing_if = "Option::is_none")]
    admission_reason: Option<CapabilityRejectionReason>,
}

/// Emit the terminal `error` event for a failure that left no run record.
pub(crate) fn emit_error(message: &str, exit_code: u8) {
    emit_error_with_admission_reason(message, exit_code, None);
}

/// Emit a foreground dispatch failure, preserving a typed pre-run refusal
/// without parsing human-facing text or changing the exit status.
pub(crate) fn emit_dispatch_error(error: &anyhow::Error) {
    let admission_reason = error.chain().find_map(|cause| {
        match cause
            .downcast_ref::<CapabilityAdmissionError>()?
            .evidence
            .decision
        {
            CapabilityAdmissionDecision::Rejected(reason) => Some(reason),
            CapabilityAdmissionDecision::Admitted => None,
        }
    });
    emit_error_with_admission_reason(&format!("{error:#}"), 1, admission_reason);
}

fn emit_error_with_admission_reason(
    message: &str,
    exit_code: u8,
    admission_reason: Option<CapabilityRejectionReason>,
) {
    emit(
        "error",
        ErrorBody {
            message,
            error: message,
            exit_code,
            admission_reason,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_flattens_body_after_schema_and_type() {
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "text_delta",
            body: TextBody { text: "hi" },
        };
        let line = serde_json::to_string(&envelope).expect("serialize");
        assert_eq!(
            line,
            r#"{"schema":"vyane-dispatch-events.v1","type":"text_delta","text":"hi"}"#
        );
    }

    #[test]
    fn error_body_carries_exit_code() {
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "error",
            body: ErrorBody {
                message: "bad target",
                error: "bad target",
                exit_code: 2,
                admission_reason: None,
            },
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).expect("serialize"))
                .expect("json");
        assert_eq!(value["type"], "error");
        assert_eq!(value["exit_code"], 2);
        assert_eq!(value["message"], "bad target");
        assert_eq!(value["error"], "bad target");
        assert!(value.get("admission_reason").is_none());
    }

    fn sample_outcome(target_model: &str, effective_model: Option<&str>) -> DispatchOutcome {
        let now = chrono::Utc::now();
        DispatchOutcome {
            output: Some("ok".into()),
            native_session_id: None,
            persistence: DispatchPersistence {
                ledger: vyane_kernel::PersistenceStep::Saved,
                session: vyane_kernel::PersistenceStep::NotRequested,
            },
            record: vyane_core::RunRecord {
                run_id: "0198c0de-0000-7000-8000-00000000b001".into(),
                owner: "local".into(),
                started_at: now,
                finished_at: now,
                task_digest: "0123456789abcdef".into(),
                task_preview: None,
                workdir: None,
                sandbox: Sandbox::ReadOnly,
                target: Target {
                    provider: vyane_core::ProviderId::new("claude-code"),
                    protocol: vyane_core::Protocol::AnthropicMessages,
                    harness: Some(vyane_core::HarnessKind::ClaudeCode),
                    model: vyane_core::ModelId::new(target_model),
                },
                transport: AdapterTransport::CliWrap,
                attempts: Vec::new(),
                status: vyane_core::RunStatus::Success,
                usage: None,
                cost_usd: None,
                session_id: None,
                output_chars: Some(2),
                error: None,
                effective_model: effective_model.map(str::to_owned),
                labels: std::collections::BTreeMap::new(),
            },
        }
    }

    #[test]
    fn managed_routing_receipt_does_not_invent_observed_values() {
        for observed in [None, Some("sample"), Some("sample-high")] {
            let mut outcome = sample_outcome("sample-high", observed);
            outcome.record.target.harness = Some(vyane_core::HarnessKind::from("agy"));
            outcome
                .record
                .labels
                .insert("routing.managed".into(), "v1".into());
            outcome
                .record
                .labels
                .insert("routing.requested_model".into(), "sample".into());
            outcome
                .record
                .labels
                .insert(vyane_core::APPLIED_EFFORT_LABEL.into(), "high".into());
            let expected = serde_json::json!({
                "requested_model":"sample","requested_effort":"high",
                "actual_model":observed,"actual_effort":(observed == Some("sample-high")).then_some("high"),
            });
            let result = serde_json::to_value(result_body(&outcome)).expect("serialize result");
            assert_eq!(result["routing"], expected);
            let rest = serde_json::to_value(crate::api::DispatchResponse::from(outcome))
                .expect("serialize response");
            assert_eq!(rest["routing"], expected);
        }
    }

    #[test]
    fn result_event_prefers_effective_model_and_falls_back_to_target_model() {
        let harness_default = sample_outcome("", Some("resolved-model-v1"));
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "result",
            body: result_body(&harness_default),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).expect("serialize"))
                .expect("json");
        assert_eq!(value["schema"], DISPATCH_EVENTS_SCHEMA);
        assert_eq!(value["type"], "result");
        assert_eq!(value["model"], "resolved-model-v1");
        assert_eq!(value["target"]["model"], "");

        let explicit_with_effective = sample_outcome("requested-alias", Some("resolved-model-v2"));
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "result",
            body: result_body(&explicit_with_effective),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).expect("serialize"))
                .expect("json");
        assert_eq!(value["model"], "resolved-model-v2");
        assert_eq!(value["target"]["model"], "requested-alias");

        let explicit_without_effective = sample_outcome("requested-model", None);
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "result",
            body: result_body(&explicit_without_effective),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).expect("serialize"))
                .expect("json");
        assert_eq!(value["model"], "requested-model");

        let empty_effective_falls_back = sample_outcome("requested-model", Some(""));
        let envelope = Envelope {
            schema: DISPATCH_EVENTS_SCHEMA,
            kind: "result",
            body: result_body(&empty_effective_falls_back),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&envelope).expect("serialize"))
                .expect("json");
        assert_eq!(value["model"], "requested-model");
    }
}
