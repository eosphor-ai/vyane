#![allow(clippy::unwrap_used)]

#[allow(unused_imports)]
use crate::common;

use std::future::Future;
use std::sync::Mutex;

use async_trait::async_trait;
use vyane_core::{CancellationToken, ModelId, Protocol, ProviderId, Target};
use vyane_kernel::{
    COLLABORATION_MAX_PARTICIPANTS_CAP, COLLABORATION_MAX_ROUNDS_CAP, CollaborationLimits,
    CollaborationPattern, CollaborationStatus, RoundOutcome,
};
use vyane_ledger::EventLog;
use vyane_service::{
    CollaborationExecutor, CollaborationRequest, CollaborationResult, CollaborationRunError,
    CollaborationRunner, CollaborationStepInput, CollaborationStepOutput,
    MAX_COLLABORATION_PRIOR_ENTRY_BYTES, MAX_COLLABORATION_RESPONSE_BYTES,
    MAX_COLLABORATION_ROUND_CONTEXT_BYTES, MAX_COLLABORATION_TASK_BYTES, parse_round_outcome,
};

const SECRET: &str = "sk-collab-integration-secret-0123456789";

struct Script {
    outcomes: Mutex<Vec<RoundOutcome>>,
    fixed: Option<String>,
    calls: Mutex<Vec<CollaborationStepInput>>,
    cancel_after_first: Option<CancellationToken>,
    fail_first: bool,
}

impl Script {
    fn outcomes(outcomes: Vec<RoundOutcome>) -> Self {
        Self {
            outcomes: Mutex::new(outcomes),
            fixed: None,
            calls: Mutex::new(Vec::new()),
            cancel_after_first: None,
            fail_first: false,
        }
    }

    fn fixed(mut self, response: impl Into<String>) -> Self {
        self.fixed = Some(response.into());
        self
    }

    fn fail_first(mut self) -> Self {
        self.fail_first = true;
        self
    }

    fn cancel_after_first(mut self, cancel: CancellationToken) -> Self {
        self.cancel_after_first = Some(cancel);
        self
    }

    fn calls(&self) -> Vec<CollaborationStepInput> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl CollaborationExecutor for Script {
    async fn execute(
        &self,
        input: &CollaborationStepInput,
    ) -> Result<CollaborationStepOutput, CollaborationRunError> {
        let call_number = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(input.clone());
            calls.len()
        };
        if self.fail_first {
            return Err(CollaborationRunError::Unavailable);
        }
        let outcome = self.outcomes.lock().unwrap().remove(0);
        if call_number == 1
            && let Some(cancel) = &self.cancel_after_first
        {
            cancel.cancel();
        }
        let response = self
            .fixed
            .clone()
            .unwrap_or_else(|| format!("note-{call_number}"));
        Ok(CollaborationStepOutput::new(outcome, response))
    }
}

#[async_trait]
impl CollaborationExecutor for &Script {
    async fn execute(
        &self,
        input: &CollaborationStepInput,
    ) -> Result<CollaborationStepOutput, CollaborationRunError> {
        (*self).execute(input).await
    }
}

fn participant(model: &str) -> Target {
    Target {
        provider: ProviderId::new("stub"),
        protocol: Protocol::OpenaiChat,
        harness: None,
        model: ModelId::new(model),
    }
}

fn limits(max_rounds: u32) -> CollaborationLimits {
    CollaborationLimits {
        max_rounds,
        max_participants: 4,
    }
}

fn request(
    task: &str,
    pattern: CollaborationPattern,
    models: &[&str],
    max_rounds: u32,
) -> CollaborationRequest {
    CollaborationRequest::new(
        task,
        pattern,
        models.iter().copied().map(participant).collect(),
        limits(max_rounds),
    )
}

async fn run(
    script: &Script,
    request: CollaborationRequest,
    cancel: &CancellationToken,
) -> Result<CollaborationResult, CollaborationRunError> {
    CollaborationRunner::new(script).run(&request, cancel).await
}

fn models(script: &Script) -> Vec<String> {
    script
        .calls()
        .iter()
        .map(|call| call.participant.model.as_str().to_owned())
        .collect()
}

fn assert_send<F: Future + Send>(_: F) {}

#[test]
fn collaboration_runner_run_is_send() {
    let script = Script::outcomes(vec![RoundOutcome::Consensus]);
    let runner = CollaborationRunner::new(&script);
    let task = request(
        "check the patch",
        CollaborationPattern::Review,
        &["solo"],
        2,
    );
    let cancel = CancellationToken::new();
    assert_send(runner.run(&task, &cancel));
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let logged = CollaborationRunner::new(&script).with_event_log("local", events);
    assert_send(logged.run(&task, &cancel));
    assert!(
        !root.path().join("events").exists(),
        "building the send future must not open event storage"
    );
}

#[tokio::test]
async fn review_stops_when_the_first_participant_approves() {
    let solo = Script::outcomes(vec![RoundOutcome::Consensus]);
    let solo_result = run(
        &solo,
        request(
            "check the patch",
            CollaborationPattern::Review,
            &["solo"],
            4,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(solo_result.status, CollaborationStatus::Converged);
    assert_eq!(solo_result.pattern, CollaborationPattern::Review);
    assert_eq!(solo_result.rounds_completed, 1);
    assert_eq!(solo_result.records.len(), 1);
    assert_eq!(solo_result.records[0].round, 1);
    assert_eq!(solo_result.records[0].outcome, RoundOutcome::Consensus);
    assert_eq!(models(&solo), ["solo"]);

    let group = Script::outcomes(vec![RoundOutcome::Consensus]);
    let group_result = run(
        &group,
        request(
            "check the patch",
            CollaborationPattern::Review,
            &["first", "second", "third"],
            4,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(group_result.status, CollaborationStatus::Converged);
    assert_eq!(group_result.rounds_completed, 1);
    assert_eq!(group_result.records.len(), 1);
    assert_eq!(models(&group), ["first"]);
    assert!(!group.calls()[0].prompt.contains("Earlier rounds"));
}

#[tokio::test]
async fn consensus_carries_bounded_context_until_the_round_agrees() {
    let script = Script::outcomes(vec![
        RoundOutcome::Continue,
        RoundOutcome::Consensus,
        RoundOutcome::Consensus,
        RoundOutcome::Consensus,
    ]);
    let result = run(
        &script,
        request(
            "agree on the wording",
            CollaborationPattern::Consensus,
            &["left", "right"],
            4,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(result.status, CollaborationStatus::Converged);
    assert_eq!(result.rounds_completed, 2);
    assert_eq!(result.records.len(), 4);
    assert_eq!(
        result
            .records
            .iter()
            .map(|record| (record.round, record.outcome))
            .collect::<Vec<_>>(),
        vec![
            (1, RoundOutcome::Continue),
            (1, RoundOutcome::Consensus),
            (2, RoundOutcome::Consensus),
            (2, RoundOutcome::Consensus),
        ]
    );
    assert_eq!(models(&script), ["left", "right", "left", "right"]);

    let calls = script.calls();
    assert!(!calls[0].prompt.contains("Earlier rounds"));
    assert!(!calls[1].prompt.contains("note-1"));
    let later = &calls[2].prompt;
    assert!(later.contains("note-1"));
    assert!(later.contains("note-2"));
    assert!(later.find("note-1").unwrap() < later.find("note-2").unwrap());
    let start = later.find("## Earlier rounds").unwrap();
    let end = later.find("End with one final line").unwrap();
    assert!(end - start <= MAX_COLLABORATION_ROUND_CONTEXT_BYTES);
    assert_eq!(calls[2].round, 2);
    assert_eq!(calls[3].prompt.as_str(), later.as_str());
}

#[tokio::test]
async fn debate_reaches_max_rounds_and_bounds_prior_context() {
    let long = "你".repeat(20_000);
    assert!(long.len() > MAX_COLLABORATION_RESPONSE_BYTES);
    let script = Script::outcomes(vec![
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
    ])
    .fixed(long.clone());
    let result = run(
        &script,
        request(
            "hold the debate",
            CollaborationPattern::Debate,
            &["pro", "con"],
            2,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();

    assert_eq!(result.status, CollaborationStatus::MaxRoundsReached);
    assert_eq!(result.rounds_completed, 2);
    assert_eq!(result.records.len(), 4);
    assert!(
        result
            .records
            .iter()
            .all(|record| record.outcome == RoundOutcome::Continue)
    );
    let stored = &result.outputs[0].response;
    assert!(stored.len() <= MAX_COLLABORATION_RESPONSE_BYTES);
    assert!(long.is_char_boundary(stored.len()));
    assert!(stored.chars().all(|character| character == '你'));
    assert!(!stored.contains('\u{FFFD}'));

    let prefix = "你".repeat(MAX_COLLABORATION_PRIOR_ENTRY_BYTES / "你".len());
    let calls = script.calls();
    let later = &calls[2].prompt;
    assert!(later.contains(&prefix));
    assert!(!later.contains(&"你".repeat(prefix.chars().count() + 1)));
    assert!(later.contains("[truncated]"));
    assert!(!later.contains('\u{FFFD}'));
    let start = later.find("## Earlier rounds").unwrap();
    let end = later.find("End with one final line").unwrap();
    assert!(end - start <= MAX_COLLABORATION_ROUND_CONTEXT_BYTES);
    assert_eq!(models(&script), ["pro", "con", "pro", "con"]);

    let omitted = Script::outcomes(vec![
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
    ])
    .fixed(long);
    let omitted_result = run(
        &omitted,
        request(
            "hold the debate",
            CollaborationPattern::Debate,
            &["pro", "con"],
            2,
        )
        .round_context(false),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(omitted_result.status, CollaborationStatus::MaxRoundsReached);
    let quiet = &omitted.calls()[2].prompt;
    assert!(!quiet.contains('你'));
    assert!(!quiet.contains("Earlier rounds"));
    assert!(!quiet.contains("[truncated]"));
    assert!(quiet.contains("hold the debate"));
    assert!(quiet.contains("Collaboration pattern: debate"));

    let blank = Script::outcomes(vec![
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
        RoundOutcome::Continue,
    ])
    .fixed(" \n\t ");
    let _ = run(
        &blank,
        request(
            "hold the debate",
            CollaborationPattern::Debate,
            &["pro", "con"],
            2,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    let blank_later = &blank.calls()[2].prompt;
    assert!(!blank_later.contains("Earlier rounds"));
    assert!(!blank_later.contains("[truncated]"));
    assert!(blank_later.contains("hold the debate"));
}

#[tokio::test]
async fn stopped_halts_before_the_remaining_participants() {
    let script = Script::outcomes(vec![RoundOutcome::Continue, RoundOutcome::Stopped]);
    let result = run(
        &script,
        request(
            "stop early",
            CollaborationPattern::Debate,
            &["pro", "con", "chair"],
            3,
        ),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(result.status, CollaborationStatus::Stopped);
    assert_eq!(result.rounds_completed, 1);
    assert_eq!(result.records.len(), 2);
    assert_eq!(result.records[1].outcome, RoundOutcome::Stopped);
    assert_eq!(models(&script), ["pro", "con"]);
}

#[tokio::test]
async fn cancellation_runs_no_further_participants() {
    let cancel = CancellationToken::new();
    cancel.cancel();
    let early = Script::outcomes(vec![RoundOutcome::Consensus]);
    let error = run(
        &early,
        request(
            "check the patch",
            CollaborationPattern::Review,
            &["solo"],
            2,
        ),
        &cancel,
    )
    .await
    .unwrap_err();
    assert_eq!(error, CollaborationRunError::Cancelled);
    assert!(early.calls().is_empty());
    assert!(!error.to_string().contains(SECRET));

    let mid = CancellationToken::new();
    let script = Script::outcomes(vec![RoundOutcome::Continue, RoundOutcome::Consensus])
        .cancel_after_first(mid.clone());
    let error = run(
        &script,
        request(
            "keep going",
            CollaborationPattern::Review,
            &["first", "second"],
            2,
        ),
        &mid,
    )
    .await
    .unwrap_err();
    assert_eq!(error, CollaborationRunError::Cancelled);
    assert_eq!(models(&script), ["first"]);
}

#[tokio::test]
async fn executor_error_stops_before_the_next_participant() {
    let script = Script::outcomes(Vec::new()).fail_first();
    let task = format!("{SECRET} in the task");
    let error = run(
        &script,
        request(&task, CollaborationPattern::Review, &["first", "second"], 2),
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error, CollaborationRunError::Unavailable);
    assert_eq!(models(&script), ["first"]);
    let rendered = format!("{error} {error:?} {:?}", script.calls()[0]);
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert!(script.calls()[0].prompt.contains(SECRET));
}

#[tokio::test]
async fn invalid_requests_make_zero_executor_calls() {
    let script = Script::outcomes(vec![RoundOutcome::Consensus]);
    let valid = |task: &str, pattern, models: &[&str], max_rounds| {
        request(task, pattern, models, max_rounds)
    };

    let cases = [
        (
            valid("   ", CollaborationPattern::Review, &["solo"], 2),
            CollaborationRunError::EmptyTask,
        ),
        (
            valid(
                &"x".repeat(MAX_COLLABORATION_TASK_BYTES + 1),
                CollaborationPattern::Review,
                &["solo"],
                2,
            ),
            CollaborationRunError::TaskTooLong,
        ),
    ];
    for (task, expected) in cases {
        let error = run(&script, task, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(error, expected);
    }

    let mut bad_rounds = valid("task", CollaborationPattern::Review, &["solo"], 2);
    bad_rounds.limits.max_rounds = 0;
    let mut bad_participants = valid("task", CollaborationPattern::Review, &["solo"], 2);
    bad_participants.limits.max_participants = 0;
    let mut over_rounds = valid("task", CollaborationPattern::Review, &["solo"], 2);
    over_rounds.limits.max_rounds = COLLABORATION_MAX_ROUNDS_CAP + 1;
    let mut over_participants = valid("task", CollaborationPattern::Review, &["solo"], 2);
    over_participants.limits.max_participants = COLLABORATION_MAX_PARTICIPANTS_CAP + 1;

    for (task, code) in [
        (bad_rounds, "invalid_max_rounds"),
        (over_rounds, "invalid_max_rounds"),
        (bad_participants, "invalid_max_participants"),
        (over_participants, "invalid_max_participants"),
    ] {
        let error = run(&script, task, &CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(error, CollaborationRunError::InvalidLimits { code });
    }

    for pattern in [
        CollaborationPattern::Consensus,
        CollaborationPattern::Debate,
    ] {
        let error = run(
            &script,
            valid("task", pattern, &["solo"], 2),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            CollaborationRunError::InvalidParticipants {
                code: "too_few_participants",
            }
        );
    }

    let duplicate = CollaborationRequest::new(
        "task",
        CollaborationPattern::Review,
        vec![participant("same"), participant("same")],
        limits(2),
    );
    let error = run(&script, duplicate, &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error,
        CollaborationRunError::InvalidParticipants {
            code: "duplicate_participant",
        }
    );
    assert!(script.calls().is_empty());
}

#[test]
fn verdict_parser_is_fail_closed() {
    assert_eq!(
        parse_round_outcome("because\nVERDICT: continue"),
        Some(RoundOutcome::Continue)
    );
    assert_eq!(
        parse_round_outcome("verdict: CONSENSUS"),
        Some(RoundOutcome::Consensus)
    );
    assert_eq!(
        parse_round_outcome("Verdict: stopped\n"),
        Some(RoundOutcome::Stopped)
    );
    for text in [
        "",
        "continue",
        "I think we have consensus",
        "VERDICT: approve",
        "VERDICT: continue\nextra",
        "VERDICT: stopped.",
        "VERDICT:",
    ] {
        assert_eq!(parse_round_outcome(text), None, "{text}");
    }
}

#[tokio::test]
async fn debug_and_errors_hide_the_task_and_reply() {
    let script = Script::outcomes(vec![RoundOutcome::Consensus]).fixed(SECRET);
    let task = request(SECRET, CollaborationPattern::Review, &["solo"], 2);
    let result = run(&script, task.clone(), &CancellationToken::new())
        .await
        .unwrap();
    let rendered = format!(
        "{task:?} {result:?} {:?} {:?}",
        script.calls()[0],
        result.outputs[0]
    );
    assert!(!rendered.contains(SECRET), "{rendered}");
    assert_eq!(result.outputs[0].response, SECRET);
    assert!(script.calls()[0].prompt.contains(SECRET));

    let long_task = format!("{SECRET}{}", "x".repeat(MAX_COLLABORATION_TASK_BYTES));
    let rejected = CollaborationRequest::new(
        long_task,
        CollaborationPattern::Review,
        vec![participant("solo")],
        limits(2),
    );
    let error = run(&script, rejected.clone(), &CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error, CollaborationRunError::TaskTooLong);
    let rendered = format!("{error} {error:?} {rejected:?}");
    assert!(!rendered.contains(SECRET), "{rendered}");
    for error in [
        CollaborationRunError::EmptyTask,
        CollaborationRunError::Cancelled,
        CollaborationRunError::Unavailable,
        CollaborationRunError::UnusableOutput,
        CollaborationRunError::InvalidTimeout,
        CollaborationRunError::InvalidLimits {
            code: "invalid_max_rounds",
        },
        CollaborationRunError::InvalidParticipants {
            code: "duplicate_participant",
        },
        CollaborationRunError::SessionRejected {
            code: "unexpected_round",
        },
    ] {
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SECRET), "{rendered}");
    }
}
