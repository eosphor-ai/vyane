//! End-to-end public API integration tests for `vyane_service::DurableWakeService`.

#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use vyane_service::{
    DurableWakeConfig, DurableWakeError, DurableWakeService, RetryPolicy, WAKE_MESSAGE_KIND,
    WakeAllowlist, WakeCategory, WakeDenyReason, WakeDispatch, WakeEnvelope, WakePolicyConfig,
    WakeReplayOutcome, WakeRequest, WakeServiceOutcome, WakeSink, WakeSinkError, WakeSinkReceipt,
    WakeSleeper, WakeStoreError,
};

fn at(seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000 + seconds, 0).unwrap()
}

fn build_envelope(event_id: &str, key: &str) -> vyane_service::ValidatedWakeEnvelope {
    WakeEnvelope {
        idempotency_key: key.to_string(),
        message_kind: WAKE_MESSAGE_KIND.to_string(),
        event_id: event_id.to_string(),
        event_type: "goal_completed".to_string(),
        source_label: "worker".to_string(),
        occurred_at: "2026-01-02T03:04:05Z".to_string(),
        category: "milestone".to_string(),
        summary: "Milestone reached cleanly".to_string(),
    }
    .validate()
    .unwrap()
}

#[derive(Default)]
struct NoopSleeper;

#[async_trait]
impl WakeSleeper for NoopSleeper {
    async fn sleep(&self, _duration: Duration) {}
}

struct MockSink {
    calls: AtomicUsize,
    outcomes: Mutex<VecDeque<Result<(), WakeSinkError>>>,
}

impl MockSink {
    fn new(outcomes: Vec<Result<(), WakeSinkError>>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            outcomes: Mutex::new(outcomes.into()),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl WakeSink for MockSink {
    fn name(&self) -> &str {
        "mock"
    }

    async fn deliver(&self, dispatch: &WakeDispatch) -> Result<WakeSinkReceipt, WakeSinkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let next = self
            .outcomes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Ok(()));
        next.map(|()| WakeSinkReceipt {
            destination_scope: "mock".to_string(),
            external_id: dispatch.transport_idempotency_key.clone(),
        })
    }
}

#[tokio::test]
async fn public_facade_restart_dedup_cooldown_and_dlq_replay() {
    let dir = tempfile::tempdir().unwrap();
    let make_config = || {
        let allowlist = WakeAllowlist::new()
            .allow("agent-a", "owner", WakeCategory::Milestone)
            .unwrap();
        let mut policy = WakePolicyConfig::new(allowlist);
        policy.dedup_window = Duration::from_secs(3600);
        policy.storm_window = Duration::from_secs(300);
        policy.storm_max_events = 2;
        DurableWakeConfig::new(
            dir.path().join("policy.json"),
            dir.path().join("dlq.json"),
            policy,
        )
        .with_retry_policy(RetryPolicy::new(2, 50, 200).unwrap())
        .with_dead_letter_capacity(8)
    };

    let sleeper = Arc::new(NoopSleeper);
    let mut service = DurableWakeService::open(make_config(), at(0))
        .unwrap()
        .with_sleeper(sleeper.clone());

    // 1. Allowed wake succeeds and persists policy state.
    let env_ok = build_envelope("evt-ok", "key-ok");
    let req_ok = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_ok,
    };
    let ok_sink = MockSink::new(vec![Ok(())]);
    let out = service
        .dispatch(&req_ok, at(0), Arc::clone(&ok_sink) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(out.as_str(), "delivered");

    // 2. Allowed wake fails terminally and persists dead letter.
    let env_fail = build_envelope("evt-fail", "key-fail");
    let req_fail = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_fail,
    };
    let fail_sink = MockSink::new(vec![
        Err(WakeSinkError::Retryable {
            code: "wake_sink_timeout",
            retry_after: None,
        }),
        Err(WakeSinkError::Retryable {
            code: "wake_sink_timeout",
            retry_after: None,
        }),
    ]);
    let out = service
        .dispatch(
            &req_fail,
            at(5),
            Arc::clone(&fail_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(out.as_str(), "dead_lettered");
    assert_eq!(fail_sink.calls(), 2);

    // 3. Restart from disk: duplicate denied, cooldown enforced, DLQ intact.
    drop(service);
    let mut restarted = DurableWakeService::open(make_config(), at(10))
        .unwrap()
        .with_sleeper(sleeper);
    assert_eq!(restarted.dead_letter_len(), 1);
    assert_eq!(restarted.dead_letters()[0].envelope.event_id, "evt-fail");

    let noop_sink = MockSink::new(vec![]);
    let dup = restarted
        .dispatch(&req_ok, at(15), Arc::clone(&noop_sink) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(dup, WakeServiceOutcome::Denied(WakeDenyReason::Duplicate));

    let env_third = build_envelope("evt-third", "key-third");
    let req_third = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_third,
    };
    let limited = restarted
        .dispatch(
            &req_third,
            at(16),
            Arc::clone(&noop_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        limited,
        WakeServiceOutcome::Denied(WakeDenyReason::RateLimited { .. })
    ));
    assert_eq!(noop_sink.calls(), 0);

    // 4. Failed replay preserves dead letter on disk.
    let bad_replay = MockSink::new(vec![Err(WakeSinkError::Rejected {
        code: "wake_sink_rejected",
    })]);
    let replay_fail = restarted
        .replay_dead_letter(
            "evt-fail",
            at(20),
            Arc::clone(&bad_replay) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(replay_fail.as_str(), "failed");
    assert_eq!(restarted.dead_letter_len(), 1);

    // 5. Healthy replay removes dead letter on disk across another restart.
    let good_replay = MockSink::new(vec![Ok(())]);
    let replay_ok = restarted
        .replay_dead_letter(
            "evt-fail",
            at(25),
            Arc::clone(&good_replay) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        replay_ok,
        WakeReplayOutcome::Delivered { attempts: 1, .. }
    ));
    drop(restarted);

    let after = DurableWakeService::open(make_config(), at(30)).unwrap();
    assert!(after.dead_letters().is_empty());

    // 6. Corrupt file fails closed on open.
    std::fs::write(dir.path().join("policy.json"), b"not-json").unwrap();
    let err = DurableWakeService::open(make_config(), at(35)).unwrap_err();
    assert!(matches!(
        err,
        DurableWakeError::Store(WakeStoreError::Malformed("json"))
    ));
}
