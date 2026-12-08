//! One owner-scoped EventLog fact for a terminal collaboration.
//!
//! [`CollaborationRunner`](crate::CollaborationRunner) appends exactly one
//! event after review, consensus, or debate reaches a terminal status. The
//! payload is an allowlist: run id, pattern, status, counts, and bounded
//! round summaries. Each summary stores the round, the target identity
//! (provider, protocol, harness, and model), and the outcome.
//!
//! The task, prompts, replies, credentials, endpoints, and local paths are
//! not fields of this event. An append failure returns an error kind to the
//! runner, which records that kind and leaves the collaboration result as it
//! was.

use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest as _, Sha256};
use vyane_core::Target;
use vyane_kernel::RoundRecord;
use vyane_ledger::{
    EventCategory, EventDurability, EventLog, EventLogError, EventSource, NewEvent,
};

use crate::collab::CollaborationResult;

pub const COLLAB_EVENT_STREAM: &str = "collab";
pub const COLLAB_TERMINAL_EVENT_TYPE: &str = "collab.terminal";

const EVENT_ID_PREFIX: &str = "collab.terminal.";
const MAX_REFERENCE_BYTES: usize = 256;
/// Byte cap of an EventLog payload. Round summaries are dropped from the tail
/// until the serialized payload fits. `record_count` stays the full count.
const MAX_COLLAB_TERMINAL_PAYLOAD_BYTES: usize = 16 * 1024;

/// Target identity copied into a terminal collaboration event.
///
/// Provider, protocol, harness, and model only. Credentials and endpoints are
/// not part of [`Target`] and are not added here.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CollabTerminalTarget {
    pub provider: String,
    pub protocol: String,
    pub harness: Option<String>,
    pub model: String,
}

impl CollabTerminalTarget {
    fn from_target(target: &Target) -> Self {
        Self {
            provider: target.provider.as_str().to_owned(),
            protocol: target.protocol.as_str().to_owned(),
            harness: target
                .harness
                .as_ref()
                .map(|harness| harness.as_str().to_owned()),
            model: target.model.as_str().to_owned(),
        }
    }
}

impl fmt::Debug for CollabTerminalTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabTerminalTarget")
            .field("provider", &self.provider)
            .field("protocol", &self.protocol)
            .field("harness", &self.harness)
            .field("model", &self.model)
            .finish()
    }
}

/// One redacted round summary inside a terminal collaboration event.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CollabTerminalRound {
    pub round: u32,
    pub target: CollabTerminalTarget,
    pub outcome: String,
}

impl CollabTerminalRound {
    fn from_record(record: &RoundRecord) -> Self {
        Self {
            round: record.round,
            target: CollabTerminalTarget::from_target(&record.target),
            outcome: record.outcome.as_str().to_owned(),
        }
    }
}

impl fmt::Debug for CollabTerminalRound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabTerminalRound")
            .field("round", &self.round)
            .field("target", &self.target)
            .field("outcome", &self.outcome)
            .finish()
    }
}

/// Allowlisted terminal collaboration event.
///
/// `collaboration_id` is the stable run id. The same pattern, status, round
/// count, participant count, and round records always produce the same id.
/// The task and the replies are not inputs.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct CollabTerminalEventPayload {
    pub collaboration_id: String,
    pub pattern: String,
    pub status: String,
    pub rounds_completed: u32,
    pub participant_count: usize,
    pub record_count: usize,
    pub records: Vec<CollabTerminalRound>,
}

impl CollabTerminalEventPayload {
    /// Build the allowlisted payload from a finished collaboration.
    ///
    /// `participant_count` is the declared participant list. It can be larger
    /// than `records` when a run stops before every participant is called.
    /// Reply text on the result is ignored.
    #[must_use]
    pub fn from_result(participant_count: usize, result: &CollaborationResult) -> Self {
        let records = result
            .records
            .iter()
            .map(CollabTerminalRound::from_record)
            .collect::<Vec<_>>();
        Self {
            collaboration_id: collaboration_run_id(participant_count, result),
            pattern: result.pattern.as_str().to_owned(),
            status: result.status.as_str().to_owned(),
            rounds_completed: result.rounds_completed,
            participant_count,
            record_count: records.len(),
            records,
        }
    }
}

impl fmt::Debug for CollabTerminalEventPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollabTerminalEventPayload")
            .field("collaboration_id", &self.collaboration_id)
            .field("pattern", &self.pattern)
            .field("status", &self.status)
            .field("rounds_completed", &self.rounds_completed)
            .field("participant_count", &self.participant_count)
            .field("record_count", &self.record_count)
            .field("records", &self.records)
            .finish()
    }
}

/// Stable identity for one terminal collaboration.
///
/// Short run ids stay readable. Anything that would not fit an EventLog
/// reference is a domain-separated hash.
#[must_use]
pub fn collab_terminal_event_id(collaboration_id: &str) -> String {
    let direct = format!("{EVENT_ID_PREFIX}{collaboration_id}");
    if fits_reference(&direct) {
        direct
    } else {
        let mut digest = Sha256::new();
        digest.update(b"vyane.collab.terminal.v1\0");
        digest.update(collaboration_id.as_bytes());
        format!("{EVENT_ID_PREFIX}{}", hex_encode(digest.finalize()))
    }
}

/// Append one durable `collab.terminal` event on the owner's `collab` stream.
///
/// The event id is [`collab_terminal_event_id`] of the payload run id. Round
/// summaries are dropped from the tail when the payload would exceed the
/// event log byte cap. `record_count` remains the full record count.
///
/// # Errors
///
/// Returns [`EventLogError`] when the status is not terminal or the log
/// rejects the append. The caller decides whether that failure is fatal.
pub async fn record_collab_terminal_event(
    events: &EventLog,
    owner: &str,
    participant_count: usize,
    result: &CollaborationResult,
) -> Result<(), EventLogError> {
    if !result.status.is_terminal() {
        return Err(EventLogError::InvalidInput(
            "collab terminal event requires a terminal status".into(),
        ));
    }
    let mut payload = CollabTerminalEventPayload::from_result(participant_count, result);
    bound_payload(&mut payload)?;
    let mut event = NewEvent::new(
        owner,
        EventCategory::Lifecycle,
        COLLAB_TERMINAL_EVENT_TYPE,
        EventSource::Kernel,
    );
    event.event_id = collab_terminal_event_id(&payload.collaboration_id);
    if fits_reference(&payload.collaboration_id) {
        event.correlation_id = Some(payload.collaboration_id.clone());
    }
    event.payload = payload_to_map(&payload)?;
    events
        .append(COLLAB_EVENT_STREAM, event, EventDurability::Durable)
        .await
        .map(|_| ())
}

fn collaboration_run_id(participant_count: usize, result: &CollaborationResult) -> String {
    let mut digest = Sha256::new();
    digest.update(b"vyane.collab.run.v1\0");
    update_str(&mut digest, result.pattern.as_str());
    update_str(&mut digest, result.status.as_str());
    digest.update(result.rounds_completed.to_le_bytes());
    digest.update(as_u64(participant_count).to_le_bytes());
    digest.update(as_u64(result.records.len()).to_le_bytes());
    for record in &result.records {
        digest.update(record.round.to_le_bytes());
        update_str(&mut digest, record.target.provider.as_str());
        update_str(&mut digest, record.target.protocol.as_str());
        match &record.target.harness {
            Some(harness) => {
                digest.update([1]);
                update_str(&mut digest, harness.as_str());
            }
            None => digest.update([0]),
        }
        update_str(&mut digest, record.target.model.as_str());
        update_str(&mut digest, record.outcome.as_str());
    }
    hex_encode(digest.finalize())
}

fn update_str(digest: &mut Sha256, text: &str) {
    digest.update(as_u64(text.len()).to_le_bytes());
    digest.update(text.as_bytes());
}

fn as_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn fits_reference(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_REFERENCE_BYTES && !value.contains('\0')
}

fn payload_to_map(
    payload: &CollabTerminalEventPayload,
) -> Result<BTreeMap<String, serde_json::Value>, EventLogError> {
    let value = serde_json::to_value(payload).map_err(EventLogError::Serialize)?;
    let serde_json::Value::Object(map) = value else {
        return Err(EventLogError::InvalidInput(
            "collab terminal payload must be a JSON object".into(),
        ));
    };
    Ok(map.into_iter().collect())
}

fn bound_payload(payload: &mut CollabTerminalEventPayload) -> Result<(), EventLogError> {
    loop {
        let map = payload_to_map(payload)?;
        let bytes = serde_json::to_vec(&map).map_err(EventLogError::Serialize)?;
        if bytes.len() <= MAX_COLLAB_TERMINAL_PAYLOAD_BYTES || payload.records.is_empty() {
            return Ok(());
        }
        payload.records.pop();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use vyane_core::{HarnessKind, ModelId, Protocol, ProviderId, Target};
    use vyane_kernel::{CollaborationPattern, CollaborationStatus, RoundOutcome, RoundRecord};
    use vyane_ledger::EventLog;

    use super::{
        COLLAB_EVENT_STREAM, COLLAB_TERMINAL_EVENT_TYPE, CollabTerminalEventPayload,
        MAX_COLLAB_TERMINAL_PAYLOAD_BYTES, collab_terminal_event_id, record_collab_terminal_event,
    };
    use crate::collab::{CollaborationResult, CollaborationTurnOutput};

    const SECRET: &str = "sk-collab-event-unit-secret";

    fn target(model: &str, harness: Option<HarnessKind>) -> Target {
        Target {
            provider: ProviderId::new("stub"),
            protocol: Protocol::OpenaiChat,
            harness,
            model: ModelId::new(model),
        }
    }

    fn result_with_response(response: &str) -> CollaborationResult {
        let participant = target("solo", Some(HarnessKind::CodexCli));
        CollaborationResult {
            pattern: CollaborationPattern::Review,
            status: CollaborationStatus::Converged,
            rounds_completed: 1,
            records: vec![RoundRecord::new(
                1,
                participant.clone(),
                RoundOutcome::Consensus,
            )],
            outputs: vec![CollaborationTurnOutput {
                round: 1,
                participant,
                outcome: RoundOutcome::Consensus,
                response: response.to_owned(),
            }],
        }
    }

    #[test]
    fn terminal_event_id_is_stable_and_bounded() {
        assert_eq!(collab_terminal_event_id("run-1"), "collab.terminal.run-1");
        assert_eq!(
            collab_terminal_event_id("run-1"),
            collab_terminal_event_id("run-1")
        );
        assert_ne!(
            collab_terminal_event_id("run-1"),
            collab_terminal_event_id("run-2")
        );
        let long = "x".repeat(300);
        let hashed = collab_terminal_event_id(&long);
        assert_eq!(hashed, collab_terminal_event_id(&long));
        assert!(hashed.starts_with("collab.terminal."));
        assert!(hashed.len() <= 256);
        assert!(!hashed.contains(&long));
    }

    #[test]
    fn payload_ignores_reply_text_and_keeps_the_same_run_id() {
        let first = CollabTerminalEventPayload::from_result(3, &result_with_response(SECRET));
        let second =
            CollabTerminalEventPayload::from_result(3, &result_with_response("other reply"));
        assert_eq!(first.collaboration_id, second.collaboration_id);
        assert_eq!(first, second);
        assert_eq!(first.pattern, "review");
        assert_eq!(first.status, "converged");
        assert_eq!(first.rounds_completed, 1);
        assert_eq!(first.participant_count, 3);
        assert_eq!(first.record_count, 1);
        assert_eq!(first.records.len(), 1);
        assert_eq!(first.records[0].round, 1);
        assert_eq!(first.records[0].outcome, "consensus");
        assert_eq!(first.records[0].target.provider, "stub");
        assert_eq!(first.records[0].target.protocol, "openai_chat");
        assert_eq!(
            first.records[0].target.harness.as_deref(),
            Some("codex-cli")
        );
        assert_eq!(first.records[0].target.model, "solo");
        let rendered = format!("{first:?} {}", serde_json::to_string(&first).unwrap());
        assert!(!rendered.contains(SECRET), "{rendered}");
        assert!(!rendered.contains("response"));
        assert!(!rendered.contains("endpoint"));
        assert!(!rendered.contains("credential"));
    }

    #[test]
    fn reply_text_does_not_change_the_run_id_when_the_outcome_does() {
        let agreed = result_with_response("same words");
        let mut stopped = agreed.clone();
        stopped.status = CollaborationStatus::Stopped;
        stopped.records[0] =
            RoundRecord::new(1, stopped.records[0].target.clone(), RoundOutcome::Stopped);
        let agreed_id = CollabTerminalEventPayload::from_result(1, &agreed).collaboration_id;
        let stopped_id = CollabTerminalEventPayload::from_result(1, &stopped).collaboration_id;
        assert_ne!(agreed_id, stopped_id);
        assert!(!agreed_id.contains("same words"));
        assert!(!stopped_id.contains("same words"));
    }

    #[tokio::test]
    async fn oversized_rounds_are_bounded_without_the_reply() {
        let participant = target(&"m".repeat(180), None);
        let records = (0..80)
            .map(|_| RoundRecord::new(1, participant.clone(), RoundOutcome::Continue))
            .collect::<Vec<_>>();
        let result = CollaborationResult {
            pattern: CollaborationPattern::Debate,
            status: CollaborationStatus::MaxRoundsReached,
            rounds_completed: 1,
            records,
            outputs: vec![CollaborationTurnOutput {
                round: 1,
                participant,
                outcome: RoundOutcome::Continue,
                response: SECRET.to_owned(),
            }],
        };
        let directory = crate::test_support::private_tempdir();
        let events = EventLog::new(directory.path().join("events"));
        record_collab_terminal_event(&events, "alice", 2, &result)
            .await
            .unwrap();
        let stored = events
            .read_after("alice", COLLAB_EVENT_STREAM, 0, 10)
            .await
            .unwrap();
        assert_eq!(stored.events.len(), 1);
        assert_eq!(stored.events[0].event_type, COLLAB_TERMINAL_EVENT_TYPE);
        let payload: CollabTerminalEventPayload = serde_json::from_value(
            serde_json::Value::Object(stored.events[0].payload.clone().into_iter().collect()),
        )
        .unwrap();
        assert_eq!(payload.record_count, 80);
        assert!(payload.records.len() < payload.record_count);
        assert!(!payload.records.is_empty());
        let encoded = serde_json::to_vec(&stored.events[0].payload).unwrap();
        assert!(encoded.len() <= MAX_COLLAB_TERMINAL_PAYLOAD_BYTES);
        assert!(!String::from_utf8_lossy(&encoded).contains(SECRET));
    }

    #[tokio::test]
    async fn in_progress_is_rejected_before_storage_is_opened() {
        let mut result = result_with_response(SECRET);
        result.status = CollaborationStatus::InProgress;
        let directory = crate::test_support::private_tempdir();
        let root = directory.path().join("events");
        let error = record_collab_terminal_event(&EventLog::new(&root), "alice", 1, &result)
            .await
            .unwrap_err();
        assert_eq!(error.as_str(), "invalid_input");
        assert!(!error.to_string().contains(SECRET));
        assert!(!root.exists());
    }
}
