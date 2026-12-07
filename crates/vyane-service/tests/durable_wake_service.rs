//! End-to-end public API integration tests for `vyane_service::DurableWakeService`.

#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use vyane_service::{
    DeadLetterSummary, DurableWakeConfig, DurableWakeError, DurableWakeMetrics, DurableWakeService,
    FailureClass, RetryPolicy, WAKE_MESSAGE_KIND, WakeAllowlist, WakeCategory, WakeDenyReason,
    WakeDispatch, WakeEnvelope, WakePolicyConfig, WakeReplayOutcome, WakeRequest,
    WakeServiceOutcome, WakeSink, WakeSinkError, WakeSinkReceipt, WakeSleeper, WakeStoreError,
    WakeStoreMetrics,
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

#[tokio::test]
async fn dead_letter_persist_failure_rolls_back_undelivered_policy_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let dlq_path = dir.path().join("dlq.json");
    let make_config = || {
        let allowlist = WakeAllowlist::new()
            .allow("agent-a", "owner", WakeCategory::Milestone)
            .unwrap();
        let mut policy = WakePolicyConfig::new(allowlist);
        policy.dedup_window = Duration::from_secs(3600);
        policy.storm_window = Duration::from_secs(300);
        policy.storm_max_events = 8;
        DurableWakeConfig::new(dir.path().join("policy.json"), dlq_path.clone(), policy)
            .with_retry_policy(RetryPolicy::new(2, 50, 200).unwrap())
            .with_dead_letter_capacity(8)
    };

    let sleeper = Arc::new(NoopSleeper);
    let mut service = DurableWakeService::open(make_config(), at(0))
        .unwrap()
        .with_sleeper(sleeper.clone());

    // 1. Replace DLQ path with a directory and dispatch with a Rejected sink (Permanent).
    std::fs::create_dir(&dlq_path).unwrap();
    let env_inproc = build_envelope("evt-dlq-inproc", "key-dlq-inproc");
    let req_inproc = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_inproc,
    };
    let reject_sink = MockSink::new(vec![Err(WakeSinkError::Rejected {
        code: "wake_sink_rejected",
    })]);
    let err = service
        .dispatch(
            &req_inproc,
            at(1),
            Arc::clone(&reject_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap_err();
    match err {
        DurableWakeError::DeadLetterPersist {
            record,
            policy_rolled_back,
            source,
        } => {
            assert!(policy_rolled_back);
            assert!(matches!(source, WakeStoreError::NotAFile));
            assert_eq!(record.envelope.event_id, "evt-dlq-inproc");
            assert_eq!(record.failure_class, FailureClass::Permanent);
            assert_eq!(record.last_error_code, "wake_sink_rejected");
            assert_eq!(record.attempts, 1);
            assert_eq!(record.last_error_summary, "rejected: wake_sink_rejected");
        }
        other => panic!("expected DeadLetterPersist, got {other:?}"),
    }
    assert_eq!(service.dead_letter_len(), 0);
    assert_eq!(service.policy_dedup_len(), 0);
    assert_eq!(service.policy_storm_keys(), 0);

    // Fix DLQ path and retry the same request in-process: must be allowed & delivered, not Duplicate.
    std::fs::remove_dir(&dlq_path).unwrap();
    let ok_sink = MockSink::new(vec![Ok(())]);
    let delivered = service
        .dispatch(
            &req_inproc,
            at(2),
            Arc::clone(&ok_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        delivered,
        WakeServiceOutcome::Delivered { attempts: 1, .. }
    ));
    assert_eq!(ok_sink.calls(), 1);
    assert_eq!(service.policy_dedup_len(), 1);

    // 2. Repeat with non-empty prior policy state and verify retry succeeds after restart too.
    std::fs::create_dir(&dlq_path).unwrap();
    let env_restart = build_envelope("evt-dlq-restart", "key-dlq-restart");
    let req_restart = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_restart,
    };
    let reject_sink2 = MockSink::new(vec![Err(WakeSinkError::Rejected {
        code: "wake_sink_rejected",
    })]);
    let err = service
        .dispatch(
            &req_restart,
            at(3),
            Arc::clone(&reject_sink2) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        DurableWakeError::DeadLetterPersist {
            policy_rolled_back: true,
            source: WakeStoreError::NotAFile,
            ..
        }
    ));
    assert_eq!(service.dead_letter_len(), 0);
    assert_eq!(service.policy_dedup_len(), 1);

    // Drop service, fix DLQ path, reopen from disk, and retry: must be allowed & delivered.
    drop(service);
    std::fs::remove_dir(&dlq_path).unwrap();
    let mut restarted = DurableWakeService::open(make_config(), at(4))
        .unwrap()
        .with_sleeper(sleeper.clone());
    assert_eq!(restarted.policy_dedup_len(), 1);
    assert_eq!(restarted.dead_letter_len(), 0);

    // Previously delivered event stays deduplicated across restart.
    let noop = MockSink::new(vec![]);
    let dup = restarted
        .dispatch(&req_inproc, at(5), Arc::clone(&noop) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(dup, WakeServiceOutcome::Denied(WakeDenyReason::Duplicate));

    let ok_after_restart = MockSink::new(vec![Ok(())]);
    let delivered_restart = restarted
        .dispatch(
            &req_restart,
            at(6),
            Arc::clone(&ok_after_restart) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        delivered_restart,
        WakeServiceOutcome::Delivered { attempts: 1, .. }
    ));
    assert_eq!(ok_after_restart.calls(), 1);

    // 3. Exhausted Transient failure also rolls back policy when DLQ save fails.
    std::fs::create_dir(&dlq_path).unwrap();
    let env_transient = build_envelope("evt-dlq-transient", "key-dlq-transient");
    let req_transient = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_transient,
    };
    let transient_sink = MockSink::new(vec![
        Err(WakeSinkError::Retryable {
            code: "wake_sink_unavailable",
            retry_after: None,
        }),
        Err(WakeSinkError::Retryable {
            code: "wake_sink_unavailable",
            retry_after: None,
        }),
    ]);
    let err = restarted
        .dispatch(
            &req_transient,
            at(7),
            Arc::clone(&transient_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap_err();
    match err {
        DurableWakeError::DeadLetterPersist {
            record,
            policy_rolled_back,
            source,
        } => {
            assert!(policy_rolled_back);
            assert!(matches!(source, WakeStoreError::NotAFile));
            assert_eq!(record.envelope.event_id, "evt-dlq-transient");
            assert_eq!(record.failure_class, FailureClass::Transient);
            assert_eq!(record.attempts, 2);
        }
        other => panic!("expected DeadLetterPersist, got {other:?}"),
    }
    assert_eq!(restarted.dead_letter_len(), 0);
    assert_eq!(restarted.policy_dedup_len(), 2);

    drop(restarted);
    std::fs::remove_dir(&dlq_path).unwrap();
    let mut reopened = DurableWakeService::open(make_config(), at(8))
        .unwrap()
        .with_sleeper(sleeper);
    let ok_transient = MockSink::new(vec![Ok(())]);
    let delivered_transient = reopened
        .dispatch(
            &req_transient,
            at(9),
            Arc::clone(&ok_transient) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        delivered_transient,
        WakeServiceOutcome::Delivered { attempts: 1, .. }
    ));
    assert_eq!(ok_transient.calls(), 1);
}

#[tokio::test]
async fn uncertain_delivery_dead_letter_persist_failure_keeps_dedup_committed() {
    let dir = tempfile::tempdir().unwrap();
    let dlq_path = dir.path().join("dlq.json");
    let make_config = || {
        let allowlist = WakeAllowlist::new()
            .allow("agent-a", "owner", WakeCategory::Milestone)
            .unwrap();
        let mut policy = WakePolicyConfig::new(allowlist);
        policy.dedup_window = Duration::from_secs(3600);
        policy.storm_window = Duration::from_secs(300);
        policy.storm_max_events = 4;
        DurableWakeConfig::new(dir.path().join("policy.json"), dlq_path.clone(), policy)
            .with_retry_policy(RetryPolicy::new(2, 50, 200).unwrap())
            .with_dead_letter_capacity(8)
    };

    let mut service = DurableWakeService::open(make_config(), at(0))
        .unwrap()
        .with_sleeper(Arc::new(NoopSleeper));

    std::fs::create_dir(&dlq_path).unwrap();
    let env = build_envelope("evt-uncertain", "key-uncertain");
    let req = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env,
    };
    let uncertain_sink = MockSink::new(vec![Err(WakeSinkError::Uncertain {
        code: "wake_sink_uncertain",
    })]);
    let err = service
        .dispatch(
            &req,
            at(1),
            Arc::clone(&uncertain_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap_err();
    match err {
        DurableWakeError::DeadLetterPersist {
            record,
            policy_rolled_back,
            source,
        } => {
            assert!(!policy_rolled_back);
            assert!(matches!(source, WakeStoreError::NotAFile));
            assert_eq!(record.envelope.event_id, "evt-uncertain");
            assert_eq!(record.failure_class, FailureClass::Uncertain);
            assert_eq!(record.last_error_code, "wake_sink_uncertain");
            assert_eq!(record.attempts, 1);
        }
        other => panic!("expected DeadLetterPersist, got {other:?}"),
    }
    assert_eq!(service.dead_letter_len(), 0);
    assert_eq!(service.policy_dedup_len(), 1);

    // Retry in-process must be denied as Duplicate (no duplicate storm).
    let noop = MockSink::new(vec![Ok(())]);
    let inproc_retry = service
        .dispatch(&req, at(2), Arc::clone(&noop) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(
        inproc_retry,
        WakeServiceOutcome::Denied(WakeDenyReason::Duplicate)
    );
    assert_eq!(noop.calls(), 0);

    // Fix DLQ path and restart: dedup key remains committed on disk.
    drop(service);
    std::fs::remove_dir(&dlq_path).unwrap();
    let mut restarted = DurableWakeService::open(make_config(), at(3))
        .unwrap()
        .with_sleeper(Arc::new(NoopSleeper));
    assert_eq!(restarted.policy_dedup_len(), 1);
    assert_eq!(restarted.dead_letter_len(), 0);

    let after_restart = restarted
        .dispatch(&req, at(4), Arc::clone(&noop) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(
        after_restart,
        WakeServiceOutcome::Denied(WakeDenyReason::Duplicate)
    );
    assert_eq!(noop.calls(), 0);
}

#[tokio::test]
async fn replay_dead_letter_returns_replay_ack_persist_with_receipt_on_store_failure() {
    let dir = tempfile::tempdir().unwrap();
    let dlq_path = dir.path().join("dlq.json");
    let make_config = || {
        let allowlist = WakeAllowlist::new()
            .allow("agent-a", "owner", WakeCategory::Milestone)
            .unwrap();
        let mut policy = WakePolicyConfig::new(allowlist);
        policy.dedup_window = Duration::from_secs(3600);
        policy.storm_window = Duration::from_secs(300);
        policy.storm_max_events = 4;
        DurableWakeConfig::new(dir.path().join("policy.json"), dlq_path.clone(), policy)
            .with_retry_policy(RetryPolicy::new(2, 50, 200).unwrap())
            .with_dead_letter_capacity(8)
    };

    let mut service = DurableWakeService::open(make_config(), at(0))
        .unwrap()
        .with_sleeper(Arc::new(NoopSleeper));

    let env = build_envelope("evt-replay-ack", "key-replay-ack");
    let req = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env,
    };
    let reject_sink = MockSink::new(vec![Err(WakeSinkError::Rejected {
        code: "wake_sink_rejected",
    })]);
    let out = service
        .dispatch(&req, at(1), Arc::clone(&reject_sink) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(out.as_str(), "dead_lettered");
    assert_eq!(service.dead_letter_len(), 1);

    // Replace DLQ file with a directory so post-delivery removal persistence fails.
    // Move the private snapshot aside via rename so its owner-only permissions are preserved.
    let backup_dlq_path = dir.path().join("dlq.json.bak");
    std::fs::rename(&dlq_path, &backup_dlq_path).unwrap();
    std::fs::create_dir(&dlq_path).unwrap();

    let ok_sink = MockSink::new(vec![Ok(())]);
    let err = service
        .replay_dead_letter(
            "evt-replay-ack",
            at(5),
            Arc::clone(&ok_sink) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap_err();
    match err {
        DurableWakeError::ReplayAckPersist { receipt, source } => {
            assert_eq!(
                receipt,
                WakeSinkReceipt {
                    destination_scope: "mock".to_string(),
                    external_id: "key-replay-ack".to_string(),
                }
            );
            assert!(matches!(source, WakeStoreError::NotAFile));
        }
        other => panic!("expected ReplayAckPersist, got {other:?}"),
    }
    assert_eq!(ok_sink.calls(), 1);
    // Record must remain preserved in memory.
    assert_eq!(service.dead_letter_len(), 1);
    assert_eq!(
        service.dead_letters()[0].envelope.event_id,
        "evt-replay-ack"
    );

    // Restore snapshot and reopen: record remains preserved on disk too.
    drop(service);
    std::fs::remove_dir(&dlq_path).unwrap();
    std::fs::rename(&backup_dlq_path, &dlq_path).unwrap();
    let reopened = DurableWakeService::open(make_config(), at(10)).unwrap();
    assert_eq!(reopened.dead_letter_len(), 1);
    assert_eq!(
        reopened.dead_letters()[0].envelope.event_id,
        "evt-replay-ack"
    );
}

#[tokio::test]
async fn store_metrics_track_commits_per_store_without_leaking_paths() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("private-state-hunter2");
    std::fs::create_dir_all(&state_dir).unwrap();
    let policy_path = state_dir.join("policy-snapshot.json");
    let dlq_path = state_dir.join("dead-letter-snapshot.json");
    let allowlist = WakeAllowlist::new()
        .allow("agent-a", "owner", WakeCategory::Milestone)
        .unwrap();
    let config = DurableWakeConfig::new(
        policy_path.clone(),
        dlq_path.clone(),
        WakePolicyConfig::new(allowlist),
    )
    .with_retry_policy(RetryPolicy::new(1, 50, 200).unwrap());
    let mut service = DurableWakeService::open(config, at(0))
        .unwrap()
        .with_sleeper(Arc::new(NoopSleeper));

    // A freshly opened service has committed nothing to either store.
    let fresh = service.store_metrics();
    assert_eq!(fresh, DurableWakeMetrics::default());
    assert_eq!(fresh.policy(), WakeStoreMetrics::default());
    assert_eq!(fresh.dead_letter(), WakeStoreMetrics::default());
    assert!(fresh.policy.last_commit_outcome.is_none());

    // A denied dispatch (sender not allowlisted) commits nothing anywhere.
    let env_denied = build_envelope("evt-denied", "key-denied");
    let denied_req = WakeRequest {
        sender: "agent-unknown",
        target: "owner",
        envelope: &env_denied,
    };
    let unused = MockSink::new(vec![]);
    let denied = service
        .dispatch(&denied_req, at(1), Arc::clone(&unused) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert!(matches!(denied, WakeServiceOutcome::Denied(_)));
    assert_eq!(unused.calls(), 0);
    assert_eq!(service.store_metrics(), DurableWakeMetrics::default());

    // An allowed, delivered dispatch commits the policy store exactly once
    // and leaves the dead-letter store untouched.
    let env_ok = build_envelope("evt-ok", "key-ok");
    let ok_req = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_ok,
    };
    let delivered = service
        .dispatch(
            &ok_req,
            at(2),
            MockSink::new(vec![Ok(())]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(delivered.as_str(), "delivered");
    let after_ok = service.store_metrics();
    assert_eq!(after_ok.policy.commits_total, 1);
    assert!(after_ok.policy.last_commit_outcome.is_some());
    assert!(after_ok.policy.post_rename_dir_sync_failures <= after_ok.policy.commits_total);
    assert_eq!(after_ok.dead_letter, WakeStoreMetrics::default());

    // A duplicate is denied and commits nothing further.
    let duplicate = service
        .dispatch(&ok_req, at(3), Arc::clone(&unused) as Arc<dyn WakeSink>)
        .await
        .unwrap();
    assert_eq!(
        duplicate,
        WakeServiceOutcome::Denied(WakeDenyReason::Duplicate)
    );
    assert_eq!(service.store_metrics(), after_ok);

    // A terminal delivery failure commits policy state once more and
    // persists one dead letter.
    let env_fail = build_envelope("evt-fail", "key-fail");
    let fail_req = WakeRequest {
        sender: "agent-a",
        target: "owner",
        envelope: &env_fail,
    };
    let dead = service
        .dispatch(
            &fail_req,
            at(4),
            MockSink::new(vec![Err(WakeSinkError::Rejected {
                code: "wake_sink_rejected",
            })]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(dead.as_str(), "dead_lettered");
    let after_dead = service.store_metrics();
    assert_eq!(after_dead.policy.commits_total, 2);
    assert_eq!(after_dead.dead_letter.commits_total, 1);
    assert!(after_dead.dead_letter.last_commit_outcome.is_some());

    // A failed replay keeps the record and commits nothing.
    let failed_replay = service
        .replay_dead_letter(
            "evt-fail",
            at(5),
            MockSink::new(vec![Err(WakeSinkError::Rejected {
                code: "wake_sink_rejected",
            })]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(failed_replay.as_str(), "failed");
    assert_eq!(service.store_metrics(), after_dead);

    // A successful replay ack commits the dead-letter removal only.
    let replayed = service
        .replay_dead_letter(
            "evt-fail",
            at(6),
            MockSink::new(vec![Ok(())]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(replayed, WakeReplayOutcome::Delivered { .. }));
    assert_eq!(service.dead_letter_len(), 0);
    let after_replay = service.store_metrics();
    assert_eq!(after_replay.policy, after_dead.policy);
    assert_eq!(after_replay.dead_letter.commits_total, 2);

    // Debug output is counters and outcome tags only: no paths, file names,
    // directory names, or envelope payload text.
    let rendered = format!("{after_replay:?} {:?}", after_replay.policy);
    for forbidden in [
        state_dir.to_string_lossy().as_ref(),
        dir.path().to_string_lossy().as_ref(),
        "hunter2",
        "policy-snapshot",
        "dead-letter-snapshot",
        "evt-fail",
        "key-fail",
        "Milestone reached",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "{forbidden} leaked into {rendered}"
        );
    }
    assert!(rendered.contains("commits_total"), "{rendered}");

    // Counters are per service instance and restart at zero after reopen.
    drop(service);
    let allowlist = WakeAllowlist::new()
        .allow("agent-a", "owner", WakeCategory::Milestone)
        .unwrap();
    let reopened = DurableWakeService::open(
        DurableWakeConfig::new(policy_path, dlq_path, WakePolicyConfig::new(allowlist)),
        at(7),
    )
    .unwrap();
    assert_eq!(reopened.store_metrics(), DurableWakeMetrics::default());
}

const SUMMARY_SENDER: &str = "sender-sk-livesecretvalue123";
const SUMMARY_SECRET: &str = "sk-livesecretvalue123";
const SUMMARY_PAYLOAD: &str = "payload-canary-raw-body-text";

fn summary_envelope(event_id: &str, key: &str) -> vyane_service::ValidatedWakeEnvelope {
    WakeEnvelope {
        idempotency_key: key.to_string(),
        message_kind: WAKE_MESSAGE_KIND.to_string(),
        event_id: event_id.to_string(),
        event_type: "goal_completed".to_string(),
        source_label: "worker".to_string(),
        occurred_at: "2026-01-02T03:04:05Z".to_string(),
        category: "milestone".to_string(),
        summary: SUMMARY_PAYLOAD.to_string(),
    }
    .validate()
    .unwrap()
}

fn assert_summary_matches_retained(service: &DurableWakeService) {
    let records = service.dead_letters();
    let summary = service.dead_letter_summary();
    assert_eq!(summary.total, service.dead_letter_len());
    assert_eq!(summary.total, records.len());
    let count = |class: FailureClass| {
        records
            .iter()
            .filter(|record| record.failure_class == class)
            .count()
    };
    assert_eq!(summary.transient, count(FailureClass::Transient));
    assert_eq!(summary.permanent, count(FailureClass::Permanent));
    assert_eq!(summary.uncertain, count(FailureClass::Uncertain));
    assert_eq!(summary.count(FailureClass::Transient), summary.transient);
    assert_eq!(summary.count(FailureClass::Permanent), summary.permanent);
    assert_eq!(summary.count(FailureClass::Uncertain), summary.uncertain);
    assert_eq!(
        summary
            .transient
            .saturating_add(summary.permanent)
            .saturating_add(summary.uncertain),
        summary.total
    );
    assert_eq!(
        summary.oldest_failed_at,
        records.iter().map(|record| record.dead_lettered_at).min()
    );
    assert_eq!(
        summary.newest_failed_at,
        records.iter().map(|record| record.dead_lettered_at).max()
    );
}

async fn dispatch_dead_letter(
    service: &mut DurableWakeService,
    event_id: &str,
    key: &str,
    now: DateTime<Utc>,
    error: WakeSinkError,
) -> FailureClass {
    let envelope = summary_envelope(event_id, key);
    let request = WakeRequest {
        sender: SUMMARY_SENDER,
        target: "owner",
        envelope: &envelope,
    };
    let outcome = service
        .dispatch(
            &request,
            now,
            MockSink::new(vec![Err(error)]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    match outcome {
        WakeServiceOutcome::DeadLettered { record, .. } => record.failure_class,
        other => panic!("expected dead letter, got {other:?}"),
    }
}

#[tokio::test]
async fn dead_letter_summary_matches_retained_queue_and_omits_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("dlq-summary-private-canary");
    std::fs::create_dir_all(&state_dir).unwrap();
    let policy_path = state_dir.join("policy-snapshot.json");
    let dlq_path = state_dir.join("dead-letter-snapshot.json");
    let make_config = || {
        let allowlist = WakeAllowlist::new()
            .allow(SUMMARY_SENDER, "owner", WakeCategory::Milestone)
            .unwrap();
        let mut policy = WakePolicyConfig::new(allowlist);
        policy.dedup_window = Duration::from_secs(3600);
        policy.storm_window = Duration::from_secs(300);
        policy.storm_max_events = 8;
        DurableWakeConfig::new(policy_path.clone(), dlq_path.clone(), policy)
            .with_retry_policy(RetryPolicy::new(1, 50, 200).unwrap())
            .with_dead_letter_capacity(8)
    };

    let mut service = DurableWakeService::open(make_config(), at(0))
        .unwrap()
        .with_sleeper(Arc::new(NoopSleeper));

    let empty = service.dead_letter_summary();
    assert_eq!(empty, DeadLetterSummary::default());
    assert_eq!(empty.total, 0);
    assert_eq!(empty.oldest_failed_at, None);
    assert_eq!(empty.newest_failed_at, None);
    assert_summary_matches_retained(&service);
    assert_eq!(service.store_metrics(), DurableWakeMetrics::default());
    let empty_debug = format!("{empty:?}");
    assert!(empty_debug.contains("total: 0"), "{empty_debug}");
    assert!(
        !empty_debug.contains("dlq-summary-private-canary"),
        "{empty_debug}"
    );

    let transient_at = at(20);
    let permanent_at = at(10);
    let uncertain_at = at(40);
    assert_eq!(
        dispatch_dead_letter(
            &mut service,
            "evt-transient-canary",
            "key-transient-sk-livesecretvalue123",
            transient_at,
            WakeSinkError::Retryable {
                code: "wake_sink_timeout",
                retry_after: None,
            },
        )
        .await,
        FailureClass::Transient
    );
    assert_eq!(
        dispatch_dead_letter(
            &mut service,
            "evt-permanent-canary",
            "key-permanent-sk-livesecretvalue123",
            permanent_at,
            WakeSinkError::Rejected {
                code: "wake_sink_rejected",
            },
        )
        .await,
        FailureClass::Permanent
    );
    assert_eq!(
        dispatch_dead_letter(
            &mut service,
            "evt-uncertain-canary",
            "key-uncertain-sk-livesecretvalue123",
            uncertain_at,
            WakeSinkError::Uncertain {
                code: "wake_sink_uncertain",
            },
        )
        .await,
        FailureClass::Uncertain
    );

    let queued = service.dead_letters();
    assert!(
        queued.iter().all(|record| {
            record.sender.contains(SUMMARY_SECRET)
                && record.envelope.summary.contains(SUMMARY_PAYLOAD)
                && record.transport_idempotency_key.contains(SUMMARY_SECRET)
        }),
        "fixture records must actually hold the canaries"
    );
    let after_enqueue = service.dead_letter_summary();
    assert_summary_matches_retained(&service);
    assert_eq!(after_enqueue.total, 3);
    assert_eq!(after_enqueue.transient, 1);
    assert_eq!(after_enqueue.permanent, 1);
    assert_eq!(after_enqueue.uncertain, 1);
    assert_eq!(after_enqueue.oldest_failed_at, Some(permanent_at));
    assert_eq!(after_enqueue.newest_failed_at, Some(uncertain_at));
    let after_enqueue_metrics = service.store_metrics();
    assert_eq!(after_enqueue_metrics.policy.commits_total, 3);
    assert_eq!(after_enqueue_metrics.dead_letter.commits_total, 3);
    assert!(
        after_enqueue_metrics
            .dead_letter
            .last_commit_outcome
            .is_some()
    );
    assert_eq!(service.dead_letter_evicted_count(), 0);

    let failed = service
        .replay_dead_letter(
            "evt-transient-canary",
            at(60),
            MockSink::new(vec![Err(WakeSinkError::Rejected {
                code: "wake_sink_rejected",
            })]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert_eq!(failed.as_str(), "failed");
    assert_eq!(service.dead_letter_summary(), after_enqueue);
    assert_eq!(service.store_metrics(), after_enqueue_metrics);
    assert_summary_matches_retained(&service);

    let replayed = service
        .replay_dead_letter(
            "evt-permanent-canary",
            at(70),
            MockSink::new(vec![Ok(())]) as Arc<dyn WakeSink>,
        )
        .await
        .unwrap();
    assert!(matches!(
        replayed,
        WakeReplayOutcome::Delivered { attempts: 1, .. }
    ));
    let after_replay = service.dead_letter_summary();
    assert_summary_matches_retained(&service);
    assert_eq!(after_replay.total, 2);
    assert_eq!(after_replay.transient, 1);
    assert_eq!(after_replay.permanent, 0);
    assert_eq!(after_replay.uncertain, 1);
    assert_eq!(after_replay.oldest_failed_at, Some(transient_at));
    assert_eq!(after_replay.newest_failed_at, Some(uncertain_at));
    let after_replay_metrics = service.store_metrics();
    assert_eq!(after_replay_metrics.policy, after_enqueue_metrics.policy);
    // Three enqueue saves plus one removal save. The removed record is absent
    // from the summary, so commits are retained records plus that record's
    // enqueue save and its removal save.
    assert_eq!(after_replay_metrics.dead_letter.commits_total, 4);
    assert_eq!(
        after_replay_metrics.dead_letter.commits_total,
        u64::try_from(after_replay.total).unwrap() + 2
    );
    let before_reread = service.store_metrics();
    assert_eq!(service.dead_letter_summary(), after_replay);
    assert_eq!(service.store_metrics(), before_reread);

    let rendered = format!("{after_replay:?} {after_replay_metrics:?} {:?}", service);
    for forbidden in [
        state_dir.to_string_lossy().as_ref(),
        dir.path().to_string_lossy().as_ref(),
        "dlq-summary-private-canary",
        "policy-snapshot",
        "dead-letter-snapshot",
        SUMMARY_SECRET,
        SUMMARY_PAYLOAD,
        SUMMARY_SENDER,
        "evt-transient-canary",
        "evt-permanent-canary",
        "evt-uncertain-canary",
        "key-transient",
        "key-permanent",
        "key-uncertain",
        "wake_sink_rejected",
        "wake_sink_timeout",
        "wake_sink_uncertain",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "{forbidden} leaked into {rendered}"
        );
    }
    assert!(rendered.contains("total: 2"), "{rendered}");
    assert!(rendered.contains("transient: 1"), "{rendered}");
    assert!(rendered.contains("commits_total"), "{rendered}");

    drop(service);
    let reopened = DurableWakeService::open(make_config(), at(80)).unwrap();
    assert_summary_matches_retained(&reopened);
    assert_eq!(reopened.dead_letter_len(), 2);
    assert_eq!(reopened.dead_letter_summary().permanent, 0);
    assert_eq!(reopened.store_metrics(), DurableWakeMetrics::default());
}
