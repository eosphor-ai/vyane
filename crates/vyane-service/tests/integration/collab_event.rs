//! Offline EventLog coverage for terminal collaboration runs.
//!
//! These tests drive [`CollaborationRunner`] through a scripted executor.
//! They do not touch the network.

#![allow(clippy::unwrap_used)]

#[allow(unused_imports)]
use crate::common;

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use vyane_core::{CancellationToken, HarnessKind, ModelId, Protocol, ProviderId, Target};
use vyane_kernel::{CollaborationLimits, CollaborationPattern, CollaborationStatus, RoundOutcome};
use vyane_ledger::{EventCategory, EventLog, EventRecord, EventSource};
use vyane_service::{
    COLLAB_EVENT_STREAM, COLLAB_TERMINAL_EVENT_TYPE, CollabTerminalEventPayload,
    CollaborationExecutor, CollaborationRequest, CollaborationRunError, CollaborationRunner,
    CollaborationStepInput, CollaborationStepOutput, collab_terminal_event_id,
    record_collab_terminal_event,
};

const TASK_SECRET: &str = "sk-collab-task-secret-9f3a2c";
const RESPONSE_SECRET: &str = "sk-collab-response-secret-9f3a2c";
const ENDPOINT_SENTINEL: &str = "https://collab-secret.example/v1";
const PATH_SENTINEL: &str = "local-path-sentinel/var/collab-secret";

struct Script {
    outcomes: Mutex<Vec<RoundOutcome>>,
    response: String,
    calls: Mutex<Vec<CollaborationStepInput>>,
}

impl Script {
    fn new(outcomes: Vec<RoundOutcome>, response: impl Into<String>) -> Self {
        Self {
            outcomes: Mutex::new(outcomes),
            response: response.into(),
            calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl CollaborationExecutor for Script {
    async fn execute(
        &self,
        input: &CollaborationStepInput,
    ) -> Result<CollaborationStepOutput, CollaborationRunError> {
        self.calls.lock().unwrap().push(input.clone());
        let outcome = self.outcomes.lock().unwrap().remove(0);
        Ok(CollaborationStepOutput::new(outcome, self.response.clone()))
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

fn review_target() -> Target {
    Target {
        provider: ProviderId::new("stub"),
        protocol: Protocol::OpenaiChat,
        harness: Some(HarnessKind::CodexCli),
        model: ModelId::new("reviewer"),
    }
}

fn request(
    task: &str,
    pattern: CollaborationPattern,
    participants: Vec<Target>,
    max_rounds: u32,
) -> CollaborationRequest {
    CollaborationRequest::new(
        task,
        pattern,
        participants,
        CollaborationLimits {
            max_rounds,
            max_participants: 4,
        },
    )
}

async fn replay(events: &EventLog, owner: &str) -> Vec<EventRecord> {
    events
        .read_after(owner, COLLAB_EVENT_STREAM, 0, 20)
        .await
        .unwrap()
        .events
}

fn payload_of(event: &EventRecord) -> CollabTerminalEventPayload {
    serde_json::from_value(serde_json::Value::Object(
        event.payload.clone().into_iter().collect(),
    ))
    .unwrap()
}

fn assert_terminal_envelope(event: &EventRecord, owner: &str) {
    let payload = payload_of(event);
    assert_eq!(event.owner, owner);
    assert_eq!(event.stream_id, COLLAB_EVENT_STREAM);
    assert_eq!(event.event_type, COLLAB_TERMINAL_EVENT_TYPE);
    assert_eq!(event.category, EventCategory::Lifecycle);
    assert_eq!(event.source, EventSource::Kernel);
    assert!(event.summary.is_none());
    assert!(event.trace_id.is_none());
    assert_eq!(
        event.event_id,
        collab_terminal_event_id(&payload.collaboration_id)
    );
    assert_eq!(
        event.correlation_id.as_deref(),
        Some(payload.collaboration_id.as_str())
    );
    let keys: Vec<_> = event.payload.keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "collaboration_id",
            "participant_count",
            "pattern",
            "record_count",
            "records",
            "rounds_completed",
            "status",
        ]
    );
    let records = event.payload.get("records").unwrap().as_array().unwrap();
    assert_eq!(payload.record_count, records.len());
    for record in records {
        let object = record.as_object().unwrap();
        let mut record_keys: Vec<_> = object.keys().cloned().collect();
        record_keys.sort();
        assert_eq!(record_keys, ["outcome", "round", "target"]);
        let target = object.get("target").unwrap().as_object().unwrap();
        let mut target_keys: Vec<_> = target.keys().cloned().collect();
        target_keys.sort();
        assert_eq!(target_keys, ["harness", "model", "protocol", "provider"]);
    }
}

fn tree_bytes(root: &Path) -> Vec<u8> {
    let mut pending = vec![root.to_path_buf()];
    let mut bytes = Vec::new();
    while let Some(path) = pending.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(file) = fs::read(&path) {
                bytes.extend(file);
            }
        }
    }
    bytes
}

#[tokio::test]
async fn each_pattern_appends_a_durable_terminal_event() {
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));

    let review = Script::new(vec![RoundOutcome::Consensus], "approved");
    let review_result = CollaborationRunner::new(&review)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                "check the patch",
                CollaborationPattern::Review,
                vec![review_target(), participant("second"), participant("third")],
                4,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(review_result.status, CollaborationStatus::Converged);
    assert_eq!(review_result.records.len(), 1);

    let consensus = Script::new(
        vec![RoundOutcome::Consensus, RoundOutcome::Consensus],
        "agreed",
    );
    let consensus_result = CollaborationRunner::new(&consensus)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                "agree on the wording",
                CollaborationPattern::Consensus,
                vec![participant("left"), participant("right")],
                4,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(consensus_result.status, CollaborationStatus::Converged);
    assert_eq!(consensus_result.records.len(), 2);

    let debate = Script::new(
        vec![RoundOutcome::Continue, RoundOutcome::Continue],
        "still open",
    );
    let debate_result = CollaborationRunner::new(&debate)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                "hold the debate",
                CollaborationPattern::Debate,
                vec![participant("pro"), participant("con")],
                1,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(debate_result.status, CollaborationStatus::MaxRoundsReached);

    let stopped = Script::new(vec![RoundOutcome::Continue, RoundOutcome::Stopped], "halt");
    let stopped_result = CollaborationRunner::new(&stopped)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                "stop early",
                CollaborationPattern::Debate,
                vec![participant("pro"), participant("con"), participant("chair")],
                3,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(stopped_result.status, CollaborationStatus::Stopped);
    assert_eq!(stopped_result.records.len(), 2);

    let stored = replay(&events, "alice").await;
    assert_eq!(stored.len(), 4);
    for event in &stored {
        assert_terminal_envelope(event, "alice");
    }
    let payloads = stored.iter().map(payload_of).collect::<Vec<_>>();
    assert_eq!(payloads[0].pattern, "review");
    assert_eq!(payloads[0].status, "converged");
    assert_eq!(payloads[0].rounds_completed, 1);
    assert_eq!(payloads[0].participant_count, 3);
    assert_eq!(payloads[0].record_count, 1);
    assert_eq!(payloads[0].records[0].target.provider, "stub");
    assert_eq!(payloads[0].records[0].target.protocol, "openai_chat");
    assert_eq!(
        payloads[0].records[0].target.harness.as_deref(),
        Some("codex-cli")
    );
    assert_eq!(payloads[0].records[0].target.model, "reviewer");
    assert_eq!(payloads[0].records[0].outcome, "consensus");

    assert_eq!(payloads[1].pattern, "consensus");
    assert_eq!(payloads[1].status, "converged");
    assert_eq!(payloads[1].participant_count, 2);
    assert_eq!(payloads[1].record_count, 2);
    assert_eq!(payloads[1].records[0].target.model, "left");
    assert_eq!(payloads[1].records[1].target.model, "right");
    assert!(
        payloads[1]
            .records
            .iter()
            .all(|record| record.target.harness.is_none())
    );

    assert_eq!(payloads[2].pattern, "debate");
    assert_eq!(payloads[2].status, "max_rounds_reached");
    assert_eq!(payloads[2].rounds_completed, 1);
    assert_eq!(payloads[2].record_count, 2);
    assert!(
        payloads[2]
            .records
            .iter()
            .all(|record| record.outcome == "continue")
    );

    assert_eq!(payloads[3].pattern, "debate");
    assert_eq!(payloads[3].status, "stopped");
    assert_eq!(payloads[3].participant_count, 3);
    assert_eq!(payloads[3].record_count, 2);
    assert_eq!(payloads[3].records[1].outcome, "stopped");
    assert_eq!(payloads[3].records[1].target.model, "con");

    let reopened = EventLog::new(root.path().join("events"));
    let durable = replay(&reopened, "alice").await;
    assert_eq!(durable.len(), stored.len());
    assert_eq!(durable[0].event_id, stored[0].event_id);
    assert_eq!(durable[3].payload, stored[3].payload);
}

#[tokio::test]
async fn terminal_event_redacts_task_response_endpoint_and_path() {
    let task = format!("review {TASK_SECRET} at {ENDPOINT_SENTINEL} via {PATH_SENTINEL}");
    let response = format!("{RESPONSE_SECRET}\nnotes stay local");
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let script = Script::new(vec![RoundOutcome::Consensus], response.clone());
    let result = CollaborationRunner::new(&script)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                &task,
                CollaborationPattern::Review,
                vec![review_target()],
                2,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

    assert!(script.calls.lock().unwrap()[0].prompt.contains(TASK_SECRET));
    assert!(
        script.calls.lock().unwrap()[0]
            .prompt
            .contains(ENDPOINT_SENTINEL)
    );
    assert!(
        script.calls.lock().unwrap()[0]
            .prompt
            .contains(PATH_SENTINEL)
    );
    assert!(result.outputs[0].response.contains(RESPONSE_SECRET));

    let stored = replay(&events, "alice").await;
    assert_eq!(stored.len(), 1);
    assert_terminal_envelope(&stored[0], "alice");
    let payload = payload_of(&stored[0]);
    let rendered = format!("{payload:?} {}", serde_json::to_string(&stored[0]).unwrap());
    let raw = String::from_utf8_lossy(&tree_bytes(root.path())).into_owned();
    for secret in [
        TASK_SECRET,
        RESPONSE_SECRET,
        ENDPOINT_SENTINEL,
        PATH_SENTINEL,
    ] {
        assert!(!rendered.contains(secret), "{secret} leaked into the event");
        assert!(!raw.contains(secret), "{secret} leaked into storage bytes");
    }
    assert!(!raw.contains("base_url"));
    assert!(!raw.contains("credential"));
}

#[tokio::test]
async fn terminal_events_stay_inside_the_owner_stream() {
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let alice = Script::new(vec![RoundOutcome::Consensus], "alice-reply");
    CollaborationRunner::new(&alice)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                "alice reviews",
                CollaborationPattern::Review,
                vec![participant("alice-model")],
                2,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let bob = Script::new(
        vec![RoundOutcome::Consensus, RoundOutcome::Consensus],
        "bob-reply",
    );
    CollaborationRunner::new(&bob)
        .with_event_log("bob", events.clone())
        .run(
            &request(
                "bob agrees",
                CollaborationPattern::Consensus,
                vec![participant("bob-left"), participant("bob-right")],
                2,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

    let alice_events = replay(&events, "alice").await;
    let bob_events = replay(&events, "bob").await;
    assert_eq!(alice_events.len(), 1);
    assert_eq!(bob_events.len(), 1);
    assert_eq!(alice_events[0].owner, "alice");
    assert_eq!(bob_events[0].owner, "bob");
    let alice_payload = payload_of(&alice_events[0]);
    let bob_payload = payload_of(&bob_events[0]);
    assert_eq!(alice_payload.records[0].target.model, "alice-model");
    assert_eq!(bob_payload.pattern, "consensus");
    assert_ne!(alice_payload.collaboration_id, bob_payload.collaboration_id);
    let alice_wire = serde_json::to_string(&alice_events[0]).unwrap();
    let bob_wire = serde_json::to_string(&bob_events[0]).unwrap();
    assert!(!bob_wire.contains("alice-model"));
    assert!(!bob_wire.contains(&alice_payload.collaboration_id));
    assert!(!alice_wire.contains("bob-left"));
    assert!(!alice_wire.contains(&bob_payload.collaboration_id));
    assert!(replay(&events, "local").await.is_empty());
}

#[tokio::test]
async fn default_runner_opens_no_event_storage_and_keeps_the_result() {
    let task = request(
        "check the patch",
        CollaborationPattern::Review,
        vec![participant("solo")],
        2,
    );
    let plain_root = common::private_tempdir();
    let unused = plain_root.path().join("events");
    fs::create_dir(&unused).unwrap();
    let plain_script = Script::new(vec![RoundOutcome::Consensus], "note");
    let plain = CollaborationRunner::new(&plain_script)
        .run(&task, &CancellationToken::new())
        .await
        .unwrap();
    assert!(fs::read_dir(&unused).unwrap().next().is_none());
    assert_eq!(plain.status, CollaborationStatus::Converged);
    assert_eq!(plain.outputs[0].response, "note");

    let logged_root = common::private_tempdir();
    let events = EventLog::new(logged_root.path().join("events"));
    let logged_script = Script::new(vec![RoundOutcome::Consensus], "note");
    let logged = CollaborationRunner::new(&logged_script)
        .with_event_log("alice", events.clone())
        .run(&task, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(plain, logged);
    assert_eq!(replay(&events, "alice").await.len(), 1);
}

#[tokio::test]
async fn identical_runs_append_distinct_terminal_events() {
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let script = Script::new(vec![RoundOutcome::Consensus, RoundOutcome::Consensus], "ok");
    let runner = CollaborationRunner::new(&script).with_event_log("alice", events.clone());
    let task = request(
        "check the patch",
        CollaborationPattern::Review,
        vec![participant("solo")],
        2,
    );
    runner.run(&task, &CancellationToken::new()).await.unwrap();
    runner.run(&task, &CancellationToken::new()).await.unwrap();
    let stored = replay(&events, "alice").await;
    assert_eq!(stored.len(), 2);
    let first = payload_of(&stored[0]);
    let second = payload_of(&stored[1]);
    assert_ne!(first.collaboration_id, second.collaboration_id);
    assert_ne!(stored[0].event_id, stored[1].event_id);
    assert_eq!(
        stored[0].event_id,
        collab_terminal_event_id(&first.collaboration_id)
    );
    assert_eq!(
        stored[1].event_id,
        collab_terminal_event_id(&second.collaboration_id)
    );
    assert_eq!(
        stored[0].correlation_id.as_deref(),
        Some(first.collaboration_id.as_str())
    );
    assert_eq!(
        stored[1].correlation_id.as_deref(),
        Some(second.collaboration_id.as_str())
    );
    assert_eq!(first.pattern, second.pattern);
    assert_eq!(first.status, second.status);
    assert_eq!(first.participant_count, second.participant_count);
    assert_eq!(first.record_count, second.record_count);
    assert_eq!(first.records, second.records);
}

#[tokio::test]
async fn retrying_the_same_collaboration_id_reuses_the_event_id() {
    let script = Script::new(vec![RoundOutcome::Consensus], "ok");
    let result = CollaborationRunner::new(&script)
        .run(
            &request(
                "check the patch",
                CollaborationPattern::Review,
                vec![participant("solo")],
                2,
            ),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let collaboration_id = "run-retry-1";
    record_collab_terminal_event(&events, "alice", collaboration_id, 1, &result)
        .await
        .unwrap();
    record_collab_terminal_event(&events, "alice", collaboration_id, 1, &result)
        .await
        .unwrap();
    let stored = replay(&events, "alice").await;
    assert_eq!(stored.len(), 2);
    assert_eq!(stored[0].event_id, stored[1].event_id);
    assert_eq!(
        stored[0].event_id,
        collab_terminal_event_id(collaboration_id)
    );
    assert_eq!(stored[0].correlation_id, stored[1].correlation_id);
    assert_eq!(stored[0].correlation_id.as_deref(), Some(collaboration_id));
    assert_eq!(payload_of(&stored[0]).collaboration_id, collaboration_id);
    assert_eq!(payload_of(&stored[1]).collaboration_id, collaboration_id);
    assert_eq!(stored[0].payload, stored[1].payload);
}

#[tokio::test]
async fn event_log_rejection_keeps_the_collaboration_result() {
    let task = request(
        &format!("check {TASK_SECRET}"),
        CollaborationPattern::Review,
        vec![participant("solo")],
        2,
    );
    let expected_script = Script::new(vec![RoundOutcome::Consensus], RESPONSE_SECRET);
    let expected = CollaborationRunner::new(&expected_script)
        .run(&task, &CancellationToken::new())
        .await
        .unwrap();

    let directory = common::private_tempdir();
    let blocked = directory.path().join("events");
    fs::write(&blocked, b"blocked").unwrap();
    let script = Script::new(vec![RoundOutcome::Consensus], RESPONSE_SECRET);
    let result = CollaborationRunner::new(&script)
        .with_event_log("alice", EventLog::new(&blocked))
        .run(&task, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(result, expected);
    assert!(result.outputs[0].response.contains(RESPONSE_SECRET));
    assert_eq!(fs::read(&blocked).unwrap(), b"blocked");
}

#[tokio::test]
async fn cancelled_run_with_event_log_writes_nothing() {
    let root = common::private_tempdir();
    let events = EventLog::new(root.path().join("events"));
    let script = Script::new(vec![RoundOutcome::Consensus], RESPONSE_SECRET);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let error = CollaborationRunner::new(&script)
        .with_event_log("alice", events.clone())
        .run(
            &request(
                &format!("check {TASK_SECRET}"),
                CollaborationPattern::Review,
                vec![participant("solo")],
                2,
            ),
            &cancel,
        )
        .await
        .unwrap_err();
    assert_eq!(error, CollaborationRunError::Cancelled);
    assert!(replay(&events, "alice").await.is_empty());
    assert!(!root.path().join("events").exists());
    assert!(!error.to_string().contains(TASK_SECRET));
}
