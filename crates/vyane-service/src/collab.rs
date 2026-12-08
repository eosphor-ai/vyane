//! Opt-in bounded collaboration runner.
//!
//! [`CollaborationRunner`] checks one task, opens a [`CollaborationSession`]
//! for review, consensus, or debate, and asks a [`CollaborationExecutor`] for
//! each participant in declared order. The session is created before any
//! executor call, so an empty task, a bad limit, or an illegal participant
//! list fails closed with zero model calls.
//!
//! Later rounds can include bounded summaries of earlier replies. Each summary
//! is cut on a UTF-8 character boundary. A header is written only when some
//! reply text fits, so the prompt never gains an empty marker.
//!
//! [`ServiceCollaborationExecutor`] sends each turn through
//! [`VyaneService::dispatch`] with a read-only sandbox and reads one final
//! verdict line. Ordinary dispatch does not start a collaboration.
//!
//! [`CollaborationRunner::with_event_log`] records one redacted terminal
//! event after a completed run. Each run mints its own collaboration id.
//! Without the event log, no event storage is opened. An append failure
//! does not change the collaboration result.

use std::fmt;

use async_trait::async_trait;
use vyane_core::{CancellationToken, RunStatus, Sandbox, Target};
use vyane_kernel::{
    CollaborationError, CollaborationLimits, CollaborationPattern, CollaborationSession,
    CollaborationStatus, RoundOutcome, RoundRecord,
};
use vyane_ledger::EventLog;

use crate::collab_event::record_collab_terminal_event;
use crate::{DispatchParams, VyaneService};

/// Maximum UTF-8 bytes accepted for the collaboration task.
pub const MAX_COLLABORATION_TASK_BYTES: usize = 64 * 1024;

/// Maximum UTF-8 bytes stored from one participant reply.
pub const MAX_COLLABORATION_RESPONSE_BYTES: usize = 16 * 1024;

/// Maximum UTF-8 bytes of one earlier reply copied into a later prompt.
pub const MAX_COLLABORATION_PRIOR_ENTRY_BYTES: usize = 2 * 1024;

/// Maximum UTF-8 bytes of the earlier-round section appended to a prompt.
pub const MAX_COLLABORATION_ROUND_CONTEXT_BYTES: usize = 8 * 1024;

/// Per-step dispatch timeout used by [`ServiceCollaborationExecutor`] by default.
pub const DEFAULT_COLLABORATION_STEP_TIMEOUT_SECS: u64 = 300;

/// Largest per-step dispatch timeout [`ServiceCollaborationExecutor`] accepts.
pub const MAX_COLLABORATION_STEP_TIMEOUT_SECS: u64 = 1_800;

const EARLIER_HEADER: &str = "\n## Earlier rounds\n";
const FULL_TRAILER: &str = "\n";
const TRUNCATED_TRAILER: &str = "\n[truncated]\n";
const VERDICT_INSTRUCTIONS: &str = "\
\nEnd with one final line and no text after it.
VERDICT: continue
VERDICT: consensus
VERDICT: stopped
";

const _: () = {
    assert!(MAX_COLLABORATION_PRIOR_ENTRY_BYTES >= 4);
    assert!(MAX_COLLABORATION_RESPONSE_BYTES >= MAX_COLLABORATION_PRIOR_ENTRY_BYTES);
    assert!(
        MAX_COLLABORATION_ROUND_CONTEXT_BYTES
            >= MAX_COLLABORATION_PRIOR_ENTRY_BYTES + EARLIER_HEADER.len() + 64
    );
    assert!(DEFAULT_COLLABORATION_STEP_TIMEOUT_SECS >= 1);
    assert!(DEFAULT_COLLABORATION_STEP_TIMEOUT_SECS <= MAX_COLLABORATION_STEP_TIMEOUT_SECS);
};

/// Why a collaboration run stopped before a terminal session result.
///
/// Messages name the rule. They never include the task, a prompt, a reply,
/// a credential, or an endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CollaborationRunError {
    /// The task was empty after trimming.
    #[error("collaboration task is empty")]
    EmptyTask,
    /// The task exceeded [`MAX_COLLABORATION_TASK_BYTES`].
    #[error("collaboration task is too long")]
    TaskTooLong,
    /// [`CollaborationLimits::validate`] rejected the limits.
    #[error("collaboration limits are invalid ({code})")]
    InvalidLimits {
        /// Static limit category.
        code: &'static str,
    },
    /// The participant list does not satisfy the pattern.
    #[error("collaboration participants are invalid ({code})")]
    InvalidParticipants {
        /// Static participant category.
        code: &'static str,
    },
    /// The caller cancelled before the next participant.
    #[error("collaboration was cancelled")]
    Cancelled,
    /// The service adapter timeout was outside `1..=1800` seconds.
    #[error("collaboration step timeout is outside the accepted range")]
    InvalidTimeout,
    /// The executor could not obtain a reply.
    #[error("collaboration step target is unavailable")]
    Unavailable,
    /// The participant is not the exact direct target that would be dispatched.
    ///
    /// `code` is a static category such as `harness`, `protocol`, or `identity`.
    /// The message never includes the task, a prompt, or a provider id.
    #[error("collaboration participant cannot be dispatched ({code})")]
    UnsupportedParticipant {
        /// Static mismatch category.
        code: &'static str,
    },
    /// The reply was missing, empty, too long, or had no closed verdict line.
    #[error("collaboration step returned unusable output")]
    UnusableOutput,
    /// The session rejected a record, or the run ended while still open.
    #[error("collaboration session rejected a record ({code})")]
    SessionRejected {
        /// Static session category.
        code: &'static str,
    },
}

impl CollaborationRunError {
    /// Stable `snake_case` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyTask => "empty_task",
            Self::TaskTooLong => "task_too_long",
            Self::InvalidLimits { .. } => "invalid_limits",
            Self::InvalidParticipants { .. } => "invalid_participants",
            Self::Cancelled => "cancelled",
            Self::InvalidTimeout => "invalid_timeout",
            Self::Unavailable => "unavailable",
            Self::UnsupportedParticipant { .. } => "unsupported_participant",
            Self::UnusableOutput => "unusable_output",
            Self::SessionRejected { .. } => "session_rejected",
        }
    }

    /// Static detail code. Task text is never part of it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidLimits { code }
            | Self::InvalidParticipants { code }
            | Self::UnsupportedParticipant { code }
            | Self::SessionRejected { code } => code,
            other => other.as_str(),
        }
    }
}

/// One collaboration request.
///
/// `round_context` defaults to `true`: later rounds receive bounded summaries
/// of earlier replies. [`Self::round_context`] turns that off.
///
/// `Debug` reports sizes, the pattern, and the limits. It does not print the
/// task or any prompt.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollaborationRequest {
    /// Task text sent to every participant.
    pub task: String,
    /// Closed collaboration pattern.
    pub pattern: CollaborationPattern,
    /// Participants in the order they are called within each round.
    pub participants: Vec<Target>,
    /// Round and participant caps. Checked before any executor call.
    pub limits: CollaborationLimits,
    /// Whether later rounds include bounded earlier replies.
    pub round_context: bool,
}

impl CollaborationRequest {
    /// Build a request that passes earlier replies into later rounds.
    #[must_use]
    pub fn new(
        task: impl Into<String>,
        pattern: CollaborationPattern,
        participants: Vec<Target>,
        limits: CollaborationLimits,
    ) -> Self {
        Self {
            task: task.into(),
            pattern,
            participants,
            limits,
            round_context: true,
        }
    }

    /// Include bounded earlier replies in later rounds when `enabled` is set.
    ///
    /// The default from [`Self::new`] is `true`. `false` keeps every later
    /// prompt on the original task and the verdict instructions.
    #[must_use]
    pub fn round_context(mut self, enabled: bool) -> Self {
        self.round_context = enabled;
        self
    }
}

impl fmt::Debug for CollaborationRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationRequest")
            .field("task_bytes", &self.task.len())
            .field("pattern", &self.pattern)
            .field("participants", &self.participants.len())
            .field("limits", &self.limits)
            .field("round_context", &self.round_context)
            .finish()
    }
}

/// One participant turn handed to a [`CollaborationExecutor`].
///
/// `Debug` reports the prompt size, never the prompt.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollaborationStepInput {
    /// 1-based round number.
    pub round: u32,
    /// Pattern for this run.
    pub pattern: CollaborationPattern,
    /// Participant to call.
    pub participant: Target,
    /// Full prompt for this turn.
    pub prompt: String,
}

impl fmt::Debug for CollaborationStepInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationStepInput")
            .field("round", &self.round)
            .field("pattern", &self.pattern)
            .field("participant", &self.participant)
            .field("prompt_bytes", &self.prompt.len())
            .finish()
    }
}

/// Reply from one participant turn.
///
/// `response` is the reply text. `Debug` reports its size, never the text.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollaborationStepOutput {
    /// Closed outcome parsed by the executor.
    pub outcome: RoundOutcome,
    /// Reply text. The runner stores at most [`MAX_COLLABORATION_RESPONSE_BYTES`].
    pub response: String,
}

impl CollaborationStepOutput {
    /// Pair `outcome` with `response`.
    #[must_use]
    pub fn new(outcome: RoundOutcome, response: impl Into<String>) -> Self {
        Self {
            outcome,
            response: response.into(),
        }
    }
}

impl fmt::Debug for CollaborationStepOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationStepOutput")
            .field("outcome", &self.outcome)
            .field("response_bytes", &self.response.len())
            .finish()
    }
}

/// One recorded participant reply.
///
/// `Debug` reports the response size, never the response.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollaborationTurnOutput {
    /// 1-based round number.
    pub round: u32,
    /// Participant that produced this reply.
    pub participant: Target,
    /// Outcome recorded for this participant.
    pub outcome: RoundOutcome,
    /// Reply text, cut to [`MAX_COLLABORATION_RESPONSE_BYTES`] on a character boundary.
    pub response: String,
}

impl fmt::Debug for CollaborationTurnOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationTurnOutput")
            .field("round", &self.round)
            .field("participant", &self.participant)
            .field("outcome", &self.outcome)
            .field("response_bytes", &self.response.len())
            .finish()
    }
}

/// Terminal result of a collaboration run.
///
/// `Debug` reports record counts and redacted outputs. It does not print
/// reply text.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CollaborationResult {
    /// Pattern that was run.
    pub pattern: CollaborationPattern,
    /// Terminal session status.
    pub status: CollaborationStatus,
    /// Highest 1-based round that has a recorded outcome.
    pub rounds_completed: u32,
    /// Records in the order they were accepted.
    pub records: Vec<RoundRecord>,
    /// Replies in the same order as `records`.
    pub outputs: Vec<CollaborationTurnOutput>,
}

impl fmt::Debug for CollaborationResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationResult")
            .field("pattern", &self.pattern)
            .field("status", &self.status)
            .field("rounds_completed", &self.rounds_completed)
            .field("records", &self.records)
            .field("outputs", &self.outputs)
            .finish()
    }
}

/// Read a closed verdict from the final non-empty line.
///
/// The line must be `VERDICT:` plus `continue`, `consensus`, or `stopped`.
/// Keyword and value are case-insensitive. Any other final line, including
/// free-form prose, returns `None`.
#[must_use]
pub fn parse_round_outcome(text: &str) -> Option<RoundOutcome> {
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    let rest = strip_ascii_prefix(line.trim(), "verdict")?;
    let rest = rest.trim_start();
    let value = rest.strip_prefix(':')?.trim();
    match value.to_ascii_lowercase().as_str() {
        "continue" => Some(RoundOutcome::Continue),
        "consensus" => Some(RoundOutcome::Consensus),
        "stopped" => Some(RoundOutcome::Stopped),
        _ => None,
    }
}

fn strip_ascii_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let prefix_bytes = prefix.as_bytes();
    if bytes.len() < prefix_bytes.len() {
        return None;
    }
    if !bytes[..prefix_bytes.len()].eq_ignore_ascii_case(prefix_bytes) {
        return None;
    }
    Some(&text[prefix_bytes.len()..])
}

/// Runs one participant turn.
///
/// Implementations used in tests must not touch the network or any other I/O.
#[async_trait]
pub trait CollaborationExecutor: Send + Sync {
    /// Run one turn.
    ///
    /// # Errors
    ///
    /// Returns a [`CollaborationRunError`] that does not carry the prompt,
    /// the reply, a credential, or an endpoint.
    async fn execute(
        &self,
        input: &CollaborationStepInput,
    ) -> Result<CollaborationStepOutput, CollaborationRunError>;
}

/// Drives a [`CollaborationSession`] one participant at a time.
pub struct CollaborationRunner<E> {
    executor: E,
    event_log: Option<CollabEventSink>,
}

struct CollabEventSink {
    owner: String,
    events: EventLog,
}

impl<E> CollaborationRunner<E> {
    /// Wrap an executor. No turn runs until [`Self::run`].
    ///
    /// Event storage stays closed until [`Self::with_event_log`].
    #[must_use]
    pub const fn new(executor: E) -> Self {
        Self {
            executor,
            event_log: None,
        }
    }

    /// Append one redacted `collab.terminal` event for `owner` after a terminal run.
    ///
    /// Each [`Self::run`] mints a new collaboration id. The log is not opened
    /// until a collaboration reaches a terminal status. An append failure is
    /// reported as an error kind and leaves the [`CollaborationResult`] intact.
    #[must_use]
    pub fn with_event_log(mut self, owner: impl Into<String>, event_log: EventLog) -> Self {
        self.event_log = Some(CollabEventSink {
            owner: owner.into(),
            events: event_log,
        });
        self
    }
}

impl<E> fmt::Debug for CollaborationRunner<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollaborationRunner")
            .finish_non_exhaustive()
    }
}

impl<E: CollaborationExecutor> CollaborationRunner<E> {
    /// Validate `request`, open the session, then run rounds in order.
    ///
    /// `cancel` is checked before every participant call. A terminal status,
    /// cancellation, or executor error stops the run before any later
    /// participant in that round is called.
    ///
    /// # Errors
    ///
    /// Returns [`CollaborationRunError`] when the task or the session is
    /// rejected, the caller cancels, or a turn fails. Rejection and a
    /// cancellation seen before the first call perform zero executor calls.
    /// A configured event log is written only after the result is built, using
    /// the collaboration id minted for this call. Append failures are not
    /// returned.
    pub async fn run(
        &self,
        request: &CollaborationRequest,
        cancel: &CancellationToken,
    ) -> Result<CollaborationResult, CollaborationRunError> {
        let collaboration_id = uuid::Uuid::now_v7().to_string();
        validate_task(&request.task)?;
        let mut session = CollaborationSession::new(
            request.pattern,
            request.participants.clone(),
            request.limits,
        )
        .map_err(map_create_error)?;
        if cancel.is_cancelled() {
            return Err(CollaborationRunError::Cancelled);
        }

        let participants = session.participants().to_vec();
        let max_rounds = session.limits().max_rounds;
        let mut outputs = Vec::new();

        'rounds: for round in 1..=max_rounds {
            if session.status().is_terminal() {
                break;
            }
            if session.current_round() != round {
                return Err(CollaborationRunError::SessionRejected {
                    code: "unexpected_round",
                });
            }
            for participant in &participants {
                if cancel.is_cancelled() {
                    return Err(CollaborationRunError::Cancelled);
                }
                let input = CollaborationStepInput {
                    round,
                    pattern: request.pattern,
                    participant: participant.clone(),
                    prompt: build_prompt(request, round, &outputs),
                };
                let step = self.executor.execute(&input).await?;
                let response =
                    truncate_utf8(&step.response, MAX_COLLABORATION_RESPONSE_BYTES).to_owned();
                let status = session
                    .record_round(RoundRecord::new(round, participant.clone(), step.outcome))
                    .map_err(map_record_error)?;
                outputs.push(CollaborationTurnOutput {
                    round,
                    participant: participant.clone(),
                    outcome: step.outcome,
                    response,
                });
                if status.is_terminal() {
                    break 'rounds;
                }
            }
        }

        let status = session.status();
        if !status.is_terminal() {
            return Err(CollaborationRunError::SessionRejected { code: "incomplete" });
        }
        let records = session.rounds().to_vec();
        let rounds_completed = records.last().map(|record| record.round).unwrap_or(0);
        let result = CollaborationResult {
            pattern: request.pattern,
            status,
            rounds_completed,
            records,
            outputs,
        };
        self.record_terminal_event(&collaboration_id, request.participants.len(), &result)
            .await;
        Ok(result)
    }

    async fn record_terminal_event(
        &self,
        collaboration_id: &str,
        participant_count: usize,
        result: &CollaborationResult,
    ) {
        let Some(sink) = &self.event_log else {
            return;
        };
        if let Err(error) = record_collab_terminal_event(
            &sink.events,
            &sink.owner,
            collaboration_id,
            participant_count,
            result,
        )
        .await
        {
            // Kind only. A failed projection must not hide or rewrite the
            // collaboration result, and must not repeat the finished run.
            tracing::warn!(
                error = error.as_str(),
                "collab terminal event append failed"
            );
        }
    }
}

fn validate_task(task: &str) -> Result<(), CollaborationRunError> {
    if task.trim().is_empty() {
        return Err(CollaborationRunError::EmptyTask);
    }
    if task.len() > MAX_COLLABORATION_TASK_BYTES {
        return Err(CollaborationRunError::TaskTooLong);
    }
    Ok(())
}

fn map_create_error(error: CollaborationError) -> CollaborationRunError {
    let code = collaboration_error_code(error);
    match error {
        CollaborationError::InvalidMaxRounds { .. }
        | CollaborationError::InvalidMaxParticipants { .. } => {
            CollaborationRunError::InvalidLimits { code }
        }
        CollaborationError::TooFewParticipants { .. }
        | CollaborationError::TooManyParticipants { .. }
        | CollaborationError::DuplicateParticipant { .. } => {
            CollaborationRunError::InvalidParticipants { code }
        }
        CollaborationError::AlreadyTerminated { .. }
        | CollaborationError::UnknownParticipant
        | CollaborationError::RoundOutOfRange { .. }
        | CollaborationError::UnexpectedRound { .. }
        | CollaborationError::DuplicateRoundRecord { .. } => {
            CollaborationRunError::SessionRejected { code }
        }
    }
}

fn map_record_error(error: CollaborationError) -> CollaborationRunError {
    CollaborationRunError::SessionRejected {
        code: collaboration_error_code(error),
    }
}

fn collaboration_error_code(error: CollaborationError) -> &'static str {
    match error {
        CollaborationError::InvalidMaxRounds { .. } => "invalid_max_rounds",
        CollaborationError::InvalidMaxParticipants { .. } => "invalid_max_participants",
        CollaborationError::TooFewParticipants { .. } => "too_few_participants",
        CollaborationError::TooManyParticipants { .. } => "too_many_participants",
        CollaborationError::DuplicateParticipant { .. } => "duplicate_participant",
        CollaborationError::AlreadyTerminated { .. } => "already_terminated",
        CollaborationError::UnknownParticipant => "unknown_participant",
        CollaborationError::RoundOutOfRange { .. } => "round_out_of_range",
        CollaborationError::UnexpectedRound { .. } => "unexpected_round",
        CollaborationError::DuplicateRoundRecord { .. } => "duplicate_round_record",
    }
}

fn build_prompt(
    request: &CollaborationRequest,
    round: u32,
    prior: &[CollaborationTurnOutput],
) -> String {
    let mut prompt = String::with_capacity(request.task.len() + VERDICT_INSTRUCTIONS.len() + 64);
    prompt.push_str(&request.task);
    prompt.push_str("\n\nCollaboration pattern: ");
    prompt.push_str(request.pattern.as_str());
    prompt.push('\n');
    if request.round_context
        && let Some(section) = earlier_rounds_section(round, prior)
    {
        prompt.push_str(&section);
    }
    prompt.push_str(VERDICT_INSTRUCTIONS);
    prompt
}

fn earlier_rounds_section(round: u32, prior: &[CollaborationTurnOutput]) -> Option<String> {
    let mut section = String::from(EARLIER_HEADER);
    let mut included = 0usize;
    for entry in prior {
        if entry.round >= round || entry.response.trim().is_empty() {
            continue;
        }
        if !push_prior_entry(&mut section, entry) {
            break;
        }
        included += 1;
    }
    (included > 0).then_some(section)
}

fn push_prior_entry(section: &mut String, entry: &CollaborationTurnOutput) -> bool {
    let header = format!(
        "\n### Round {} {}\n",
        entry.round,
        participant_label(&entry.participant)
    );
    let budget = MAX_COLLABORATION_ROUND_CONTEXT_BYTES.saturating_sub(section.len());
    let Some(block) = prior_block(&header, &entry.response, budget) else {
        return false;
    };
    section.push_str(&block);
    true
}

fn prior_block(header: &str, output: &str, budget: usize) -> Option<String> {
    if output.trim().is_empty() {
        return None;
    }
    let capped = truncate_utf8(output, MAX_COLLABORATION_PRIOR_ENTRY_BYTES);
    if capped.is_empty() {
        return None;
    }
    let unchanged = capped.len() == output.len();
    let full_len = header.len() + capped.len() + FULL_TRAILER.len();
    if unchanged && full_len <= budget {
        let mut block = String::with_capacity(full_len);
        block.push_str(header);
        block.push_str(capped);
        block.push_str(FULL_TRAILER);
        return Some(block);
    }
    if header.len().saturating_add(TRUNCATED_TRAILER.len()) > budget {
        return None;
    }
    let body_budget = budget - header.len() - TRUNCATED_TRAILER.len();
    let body = truncate_utf8(output, body_budget.min(MAX_COLLABORATION_PRIOR_ENTRY_BYTES));
    if body.is_empty() {
        return None;
    }
    let trailer = if body.len() < output.len() {
        TRUNCATED_TRAILER
    } else {
        FULL_TRAILER
    };
    let block_len = header.len() + body.len() + trailer.len();
    if block_len > budget {
        return None;
    }
    let mut block = String::with_capacity(block_len);
    block.push_str(header);
    block.push_str(body);
    block.push_str(trailer);
    Some(block)
}

fn participant_label(target: &Target) -> String {
    format!("{}/{}", target.provider.as_str(), target.model.as_str())
}

/// Force provider/model resolution, including a provider id that starts with
/// `profile:`. A bare `provider/model` selector would take the profile branch.
fn participant_selector(target: &Target) -> String {
    format!(
        "target:{}/{}",
        target.provider.as_str(),
        target.model.as_str()
    )
}

/// Compare the participant with the target that dispatch would actually run.
///
/// Any harness is rejected. Direct HTTP is admitted only when provider,
/// protocol, and model match exactly.
fn participant_mismatch(participant: &Target, resolved: &Target) -> Option<CollaborationRunError> {
    if participant.harness.is_some() || resolved.harness.is_some() {
        return Some(CollaborationRunError::UnsupportedParticipant { code: "harness" });
    }
    if participant.protocol != resolved.protocol {
        return Some(CollaborationRunError::UnsupportedParticipant { code: "protocol" });
    }
    if participant.provider != resolved.provider || participant.model != resolved.model {
        return Some(CollaborationRunError::UnsupportedParticipant { code: "identity" });
    }
    None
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

/// Sends each turn through [`VyaneService::dispatch`] with a read-only sandbox.
///
/// The selector is `target:<provider>/<model>`, so a provider id that begins
/// with `profile:` stays a provider. A harness-backed participant is rejected
/// before dispatch. A resolved direct target that differs in provider,
/// protocol, harness, or model is also rejected before dispatch. Dispatch
/// errors are dropped as values and never become part of
/// [`CollaborationRunError`]. A reply counts only when its final line is a
/// closed verdict.
pub struct ServiceCollaborationExecutor<'a> {
    service: &'a VyaneService,
    cancel: CancellationToken,
    timeout_secs: u64,
}

impl<'a> ServiceCollaborationExecutor<'a> {
    /// Build an adapter with [`DEFAULT_COLLABORATION_STEP_TIMEOUT_SECS`].
    ///
    /// `cancel` should be the same token later passed to [`CollaborationRunner::run`].
    #[must_use]
    pub fn new(service: &'a VyaneService, cancel: CancellationToken) -> Self {
        Self {
            service,
            cancel,
            timeout_secs: DEFAULT_COLLABORATION_STEP_TIMEOUT_SECS,
        }
    }

    /// Replace the per-step timeout. `timeout_secs` must be from 1 through
    /// [`MAX_COLLABORATION_STEP_TIMEOUT_SECS`].
    ///
    /// # Errors
    ///
    /// Returns [`CollaborationRunError::InvalidTimeout`] when the bound is missed.
    pub fn with_timeout(mut self, timeout_secs: u64) -> Result<Self, CollaborationRunError> {
        if !(1..=MAX_COLLABORATION_STEP_TIMEOUT_SECS).contains(&timeout_secs) {
            return Err(CollaborationRunError::InvalidTimeout);
        }
        self.timeout_secs = timeout_secs;
        Ok(self)
    }
}

impl fmt::Debug for ServiceCollaborationExecutor<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceCollaborationExecutor")
            .field("timeout_secs", &self.timeout_secs)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl CollaborationExecutor for ServiceCollaborationExecutor<'_> {
    async fn execute(
        &self,
        input: &CollaborationStepInput,
    ) -> Result<CollaborationStepOutput, CollaborationRunError> {
        if self.cancel.is_cancelled() {
            return Err(CollaborationRunError::Cancelled);
        }
        if input.participant.harness.is_some() {
            return Err(CollaborationRunError::UnsupportedParticipant { code: "harness" });
        }
        let selector = participant_selector(&input.participant);
        let resolved = match self.service.resolve(&selector) {
            Ok(resolved) => resolved,
            Err(error) => {
                drop(error);
                return Err(CollaborationRunError::Unavailable);
            }
        };
        let Some(primary) = resolved.chain.first() else {
            return Err(CollaborationRunError::Unavailable);
        };
        if resolved.chain.len() != 1 {
            return Err(CollaborationRunError::UnsupportedParticipant { code: "identity" });
        }
        if let Some(error) = participant_mismatch(&input.participant, &primary.target) {
            return Err(error);
        }
        let params = DispatchParams {
            task: input.prompt.clone(),
            target: selector,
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
                return Err(CollaborationRunError::Unavailable);
            }
        };
        let text = accepted_reply(status, output)?;
        let outcome = parse_round_outcome(&text).ok_or(CollaborationRunError::UnusableOutput)?;
        Ok(CollaborationStepOutput::new(outcome, text))
    }
}

fn accepted_reply(
    status: RunStatus,
    output: Option<String>,
) -> Result<String, CollaborationRunError> {
    match status {
        RunStatus::Success => {
            let text = output.ok_or(CollaborationRunError::UnusableOutput)?;
            if text.trim().is_empty() || text.len() > MAX_COLLABORATION_RESPONSE_BYTES {
                return Err(CollaborationRunError::UnusableOutput);
            }
            Ok(text)
        }
        RunStatus::Cancelled => Err(CollaborationRunError::Cancelled),
        _ => Err(CollaborationRunError::Unavailable),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::Future;

    use vyane_config::{ProfilePatch, ResolvedConfig};
    use vyane_core::{
        AuthStyle, CancellationToken, HarnessKind, ModelId, Protocol, ProviderId, Target,
    };
    use vyane_kernel::{CollaborationLimits, CollaborationPattern, RoundOutcome};
    use vyane_ledger::EventLog;
    use vyane_provider::{Provider, ProviderRegistry};

    use super::{
        CollaborationExecutor, CollaborationRequest, CollaborationRunError, CollaborationRunner,
        CollaborationStepInput, CollaborationStepOutput, MAX_COLLABORATION_PRIOR_ENTRY_BYTES,
        MAX_COLLABORATION_ROUND_CONTEXT_BYTES, MAX_COLLABORATION_STEP_TIMEOUT_SECS,
        ServiceCollaborationExecutor, build_prompt, parse_round_outcome, prior_block,
        truncate_utf8,
    };
    use crate::{LoadedConfig, StoragePaths, VyaneService};

    const SECRET: &str = "sk-collab-unit-secret-value";

    struct StaticConsensus;

    #[async_trait::async_trait]
    impl CollaborationExecutor for StaticConsensus {
        async fn execute(
            &self,
            _input: &CollaborationStepInput,
        ) -> Result<CollaborationStepOutput, CollaborationRunError> {
            Ok(CollaborationStepOutput::new(RoundOutcome::Consensus, "ok"))
        }
    }

    fn participant(name: &str) -> Target {
        Target {
            provider: ProviderId::new("stub"),
            protocol: Protocol::OpenaiChat,
            harness: None,
            model: ModelId::new(name),
        }
    }

    fn review_request(task: &str, participants: usize) -> CollaborationRequest {
        CollaborationRequest::new(
            task,
            CollaborationPattern::Review,
            (0..participants)
                .map(|index| participant(&format!("m{index}")))
                .collect(),
            CollaborationLimits::default(),
        )
    }

    fn assert_send<F: Future + Send>(_: F) {}

    fn service_runner_is_send<'a>(
        runner: &'a CollaborationRunner<ServiceCollaborationExecutor<'a>>,
        request: &'a CollaborationRequest,
        cancel: &'a CancellationToken,
    ) {
        assert_send(runner.run(request, cancel));
    }

    #[test]
    fn collaboration_runner_run_is_send() {
        let runner = CollaborationRunner::new(StaticConsensus);
        let request = review_request("check the patch", 1);
        let cancel = CancellationToken::new();
        assert_send(runner.run(&request, &cancel));
        let directory = tempfile::tempdir().expect("temp");
        let events = EventLog::new(directory.path().join("events"));
        let logged = CollaborationRunner::new(StaticConsensus).with_event_log("local", events);
        assert_send(logged.run(&request, &cancel));
        assert!(!directory.path().join("events").exists());
        let _ = service_runner_is_send;
    }

    #[test]
    fn runner_debug_hides_the_event_log_path() {
        let directory = tempfile::tempdir().expect("temp");
        let path = directory.path().join(SECRET);
        let runner =
            CollaborationRunner::new(StaticConsensus).with_event_log("local", EventLog::new(&path));
        let rendered = format!("{runner:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(!path.exists());
    }

    #[test]
    fn verdict_parser_accepts_only_a_final_closed_line() {
        assert_eq!(
            parse_round_outcome("notes\nVERDICT: continue"),
            Some(RoundOutcome::Continue)
        );
        assert_eq!(
            parse_round_outcome("verdict: CONSENSUS"),
            Some(RoundOutcome::Consensus)
        );
        assert_eq!(
            parse_round_outcome("  Verdict: stopped  \n"),
            Some(RoundOutcome::Stopped)
        );
        assert_eq!(
            parse_round_outcome("VERDICT: continue\nVERDICT: stopped"),
            Some(RoundOutcome::Stopped)
        );
        for text in [
            "",
            "continue",
            "We should continue",
            "VERDICT: approve",
            "VERDICT: continue\nmore prose",
            "VERDICT:",
            "VERDICT: stopped.",
            "the verdict: continue",
        ] {
            assert_eq!(parse_round_outcome(text), None, "{text}");
        }
    }

    #[test]
    fn prior_context_is_char_safe_and_omits_empty_markers() {
        let output = "你".repeat(4_000);
        assert!(!output.is_char_boundary(MAX_COLLABORATION_PRIOR_ENTRY_BYTES));
        let cut = truncate_utf8(&output, MAX_COLLABORATION_PRIOR_ENTRY_BYTES).to_owned();
        assert!(output.is_char_boundary(cut.len()));
        assert!(cut.len() < MAX_COLLABORATION_PRIOR_ENTRY_BYTES);
        assert_eq!(truncate_utf8("🙂", 1), "");
        assert_eq!(truncate_utf8("🙂", 4), "🙂");

        let header = "\n### Round 1 stub/model\n";
        let marker_only = header.len() + super::TRUNCATED_TRAILER.len();
        assert!(prior_block(header, &"你".repeat(8), marker_only).is_none());
        let one_scalar = header.len() + "你".len() + super::TRUNCATED_TRAILER.len();
        let block = prior_block(header, &"你".repeat(8), one_scalar).unwrap();
        assert!(block.contains('你'));
        assert!(block.contains("[truncated]"));
        assert!(!block.contains('\u{FFFD}'));
        assert!(!block.contains(&"你".repeat(2)));

        let request = review_request("review the change", 1);
        let blank = super::CollaborationTurnOutput {
            round: 1,
            participant: participant("m0"),
            outcome: RoundOutcome::Continue,
            response: " \n\t ".to_owned(),
        };
        let prompt = build_prompt(&request, 2, &[blank]);
        assert!(!prompt.contains("Earlier rounds"));
        assert!(!prompt.contains("[truncated]"));
        assert!(prompt.contains("Collaboration pattern: review"));

        let long = super::CollaborationTurnOutput {
            round: 1,
            participant: participant("m0"),
            outcome: RoundOutcome::Continue,
            response: output,
        };
        let prompt = build_prompt(&request, 2, &[long]);
        let section_at = prompt.find("## Earlier rounds").unwrap();
        let section_end = prompt.find("End with one final line").unwrap();
        assert!(section_end - section_at <= MAX_COLLABORATION_ROUND_CONTEXT_BYTES);
        assert!(prompt.contains(&cut));
        assert!(prompt.contains("[truncated]"));
        assert!(!prompt.contains('\u{FFFD}'));
    }

    #[test]
    fn debug_hides_task_prompt_and_response() {
        let request = review_request(SECRET, 1);
        let input = CollaborationStepInput {
            round: 1,
            pattern: CollaborationPattern::Review,
            participant: participant("m0"),
            prompt: format!("{SECRET} prompt"),
        };
        let output = CollaborationStepOutput::new(RoundOutcome::Continue, SECRET);
        let rendered = format!("{request:?} {input:?} {output:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(rendered.contains("task_bytes"));
        assert!(rendered.contains("prompt_bytes"));
        assert!(rendered.contains("response_bytes"));
        let error = CollaborationRunError::TaskTooLong;
        assert!(!error.to_string().contains(SECRET));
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
        let request = review_request(SECRET, 1);
        let error =
            CollaborationRunner::new(ServiceCollaborationExecutor::new(&service, cancel.clone()))
                .run(&request, &cancel)
                .await
                .expect_err("missing target");
        assert_eq!(error, CollaborationRunError::Unavailable);
        let rendered = format!("{error} {error:?} {request:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let early = ServiceCollaborationExecutor::new(&service, cancelled)
            .execute(&CollaborationStepInput {
                round: 1,
                pattern: CollaborationPattern::Review,
                participant: participant("missing"),
                prompt: SECRET.to_owned(),
            })
            .await
            .expect_err("cancelled");
        assert_eq!(early, CollaborationRunError::Cancelled);
        assert!(!early.to_string().contains(SECRET));

        assert!(
            ServiceCollaborationExecutor::new(&service, CancellationToken::new())
                .with_timeout(0)
                .is_err()
        );
        assert!(
            ServiceCollaborationExecutor::new(&service, CancellationToken::new())
                .with_timeout(MAX_COLLABORATION_STEP_TIMEOUT_SECS + 1)
                .is_err()
        );
        let bounded = ServiceCollaborationExecutor::new(&service, CancellationToken::new())
            .with_timeout(MAX_COLLABORATION_STEP_TIMEOUT_SECS)
            .expect("max timeout");
        let rendered = format!("{bounded:?}");
        assert!(rendered.contains("timeout_secs"));
        assert!(!rendered.contains(SECRET));
        assert_eq!(
            ServiceCollaborationExecutor::new(&service, CancellationToken::new())
                .with_timeout(0)
                .expect_err("zero timeout"),
            CollaborationRunError::InvalidTimeout
        );
    }

    fn offline_provider(protocol: Protocol) -> Provider {
        Provider {
            base_url: "http://127.0.0.1:1".into(),
            api_key_env: None,
            auth_style: AuthStyle::Bearer,
            protocol,
            default_model: Some(ModelId::new("model")),
            extra: Default::default(),
            env_inject: Default::default(),
        }
    }

    fn service_from(config: ResolvedConfig) -> (tempfile::TempDir, VyaneService) {
        let directory = tempfile::tempdir().expect("temp");
        let service = VyaneService::from_loaded_with_paths(
            LoadedConfig {
                config,
                files: Vec::new(),
                secrets: BTreeMap::new(),
            },
            StoragePaths::from_data_dir(directory.path()),
        )
        .expect("service");
        (directory, service)
    }

    async fn execute_step(
        service: &VyaneService,
        participant: Target,
    ) -> Result<CollaborationStepOutput, CollaborationRunError> {
        ServiceCollaborationExecutor::new(service, CancellationToken::new())
            .with_timeout(1)
            .expect("timeout")
            .execute(&CollaborationStepInput {
                round: 1,
                pattern: CollaborationPattern::Review,
                participant,
                prompt: SECRET.to_owned(),
            })
            .await
    }

    fn assert_closed_without_dispatch(
        error: &CollaborationRunError,
        runs: &[vyane_core::RunRecord],
    ) {
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(runs.is_empty(), "dispatch must not run");
    }

    #[tokio::test]
    async fn harness_participant_is_rejected_before_dispatch() {
        let mut providers = ProviderRegistry::new();
        providers.insert("stub", offline_provider(Protocol::OpenaiChat));
        let (_directory, service) = service_from(ResolvedConfig {
            providers,
            ..ResolvedConfig::default()
        });
        let error = execute_step(
            &service,
            Target {
                provider: ProviderId::new("stub"),
                protocol: Protocol::OpenaiChat,
                harness: Some(HarnessKind::CodexCli),
                model: ModelId::new("m0"),
            },
        )
        .await
        .expect_err("harness");
        assert_eq!(
            error,
            CollaborationRunError::UnsupportedParticipant { code: "harness" }
        );
        let runs = service
            .history(crate::HistoryFilter::default())
            .await
            .expect("history");
        assert_closed_without_dispatch(&error, &runs);
    }

    #[tokio::test]
    async fn protocol_mismatch_is_rejected_before_dispatch() {
        let mut providers = ProviderRegistry::new();
        providers.insert("stub", offline_provider(Protocol::Gemini));
        let (_directory, service) = service_from(ResolvedConfig {
            providers,
            ..ResolvedConfig::default()
        });
        let error = execute_step(
            &service,
            Target {
                provider: ProviderId::new("stub"),
                protocol: Protocol::OpenaiChat,
                harness: None,
                model: ModelId::new("m0"),
            },
        )
        .await
        .expect_err("protocol");
        assert_eq!(
            error,
            CollaborationRunError::UnsupportedParticipant { code: "protocol" }
        );
        let runs = service
            .history(crate::HistoryFilter::default())
            .await
            .expect("history");
        assert_closed_without_dispatch(&error, &runs);
    }

    #[tokio::test]
    async fn profile_prefixed_provider_is_not_routed_as_a_profile() {
        let mut providers = ProviderRegistry::new();
        providers.insert("profile:relay", offline_provider(Protocol::OpenaiChat));
        providers.insert("decoy", offline_provider(Protocol::Gemini));
        let (_directory, service) = service_from(ResolvedConfig {
            providers,
            profiles: BTreeMap::from([(
                "relay/model".to_owned(),
                ProfilePatch {
                    provider: Some("decoy".to_owned()),
                    protocol: Some(Protocol::Gemini),
                    harness: Some("none".to_owned()),
                    model: Some(ModelId::new("wrong")),
                    ..ProfilePatch::default()
                },
            )]),
            ..ResolvedConfig::default()
        });
        let error = execute_step(
            &service,
            Target {
                provider: ProviderId::new("profile:relay"),
                protocol: Protocol::OpenaiChat,
                harness: None,
                model: ModelId::new("model"),
            },
        )
        .await
        .expect_err("offline endpoint");
        assert_eq!(error, CollaborationRunError::Unavailable);
        assert!(!error.to_string().contains(SECRET));
        assert!(!format!("{error:?}").contains(SECRET));
        let runs = service
            .history(crate::HistoryFilter::default())
            .await
            .expect("history");
        assert_eq!(runs.len(), 1, "the direct target must be dispatched");
        let target = &runs[0].target;
        assert_eq!(target.provider.as_str(), "profile:relay");
        assert_eq!(target.model.as_str(), "model");
        assert_eq!(target.protocol, Protocol::OpenaiChat);
        assert!(target.harness.is_none());
    }
}
