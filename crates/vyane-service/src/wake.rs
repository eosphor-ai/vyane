//! Opt-in, restart-safe durable wake delivery service.
//!
//! [`DurableWakeService`] composes `vyane-broker`'s wake delivery primitives
//! into one cohesive service facade:
//!
//! * [`WakePolicy`] + [`FileWakePolicyStore`] enforce the fail-closed
//!   allowlist, idempotency deduplication, and storm (cooldown) limits across
//!   restarts. Policy deltas are synced before calling the
//!   sink so an immediate restart cannot trigger a duplicate wake storm.
//! * [`RetryingWakeSink`] + [`WakeSleeper`] run bounded exponential retries
//!   for transient sink failures while failing fast on permanent or uncertain
//!   errors.
//! * [`FileDeadLetterStore`] persists sanitized [`DeadLetterRecord`] entries
//!   for exhausted or terminal delivery failures and supports crash-safe
//!   replay that removes a record on disk only after delivery succeeds.
//!   [`DurableWakeService::dead_letter_summary`] counts those retained records
//!   without envelopes, error text, or snapshot paths.
//!
//! Opening a service fails closed on corrupt, oversized, wrong-schema,
//! symlinked, or non-private snapshot files; existing security or dedup state
//! is never silently wiped. Errors, `Debug` output, tracing events, and
//! persisted snapshots never include credentials, bearer tokens, raw HTTP
//! bodies, or local snapshot paths.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use thiserror::Error;
use tokio::time::Instant;
use vyane_broker::{
    DEFAULT_DEAD_LETTER_CAPACITY, DeadLetterRecord, DeadLetterSummary, FailureClass,
    FileDeadLetterStore, FileWakePolicyStore, NewDeadLetter, RetryPolicy, RetryingWakeSink,
    TokioWakeSleeper, WakeDecision, WakeDenyReason, WakeDispatch, WakePolicy, WakePolicyConfig,
    WakePolicyError, WakePolicyState, WakeRequest, WakeRetryOutcome, WakeSink, WakeSinkError,
    WakeSinkReceipt, WakeSleeper, WakeStoreError, WakeStoreMetrics,
};

/// Default per-dispatch delivery deadline budget handed to [`WakeDispatch`].
pub const DEFAULT_WAKE_DELIVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on [`DurableWakeConfig::delivery_timeout`].
pub const MAX_WAKE_DELIVERY_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Configuration for [`DurableWakeService`].
#[derive(Clone)]
pub struct DurableWakeConfig {
    policy_store_path: PathBuf,
    dead_letter_store_path: PathBuf,
    policy: WakePolicyConfig,
    retry: RetryPolicy,
    dead_letter_capacity: usize,
    delivery_timeout: Duration,
}

impl fmt::Debug for DurableWakeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableWakeConfig")
            .field("policy_store_path", &"[REDACTED]")
            .field("dead_letter_store_path", &"[REDACTED]")
            .field("retry", &self.retry)
            .field("dead_letter_capacity", &self.dead_letter_capacity)
            .field("delivery_timeout", &self.delivery_timeout)
            .finish_non_exhaustive()
    }
}

impl DurableWakeConfig {
    /// Build a durable wake configuration with default retry policy,
    /// [`DEFAULT_DEAD_LETTER_CAPACITY`], and [`DEFAULT_WAKE_DELIVERY_TIMEOUT`].
    #[must_use]
    pub fn new(
        policy_store_path: impl Into<PathBuf>,
        dead_letter_store_path: impl Into<PathBuf>,
        policy: WakePolicyConfig,
    ) -> Self {
        Self {
            policy_store_path: policy_store_path.into(),
            dead_letter_store_path: dead_letter_store_path.into(),
            policy,
            retry: RetryPolicy::default(),
            dead_letter_capacity: DEFAULT_DEAD_LETTER_CAPACITY,
            delivery_timeout: DEFAULT_WAKE_DELIVERY_TIMEOUT,
        }
    }

    /// Override the bounded retry policy used for live delivery and replay.
    #[must_use]
    pub const fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Override the maximum number of retained dead-letter records.
    #[must_use]
    pub const fn with_dead_letter_capacity(mut self, capacity: usize) -> Self {
        self.dead_letter_capacity = capacity;
        self
    }

    /// Override the per-dispatch delivery deadline budget.
    #[must_use]
    pub const fn with_delivery_timeout(mut self, timeout: Duration) -> Self {
        self.delivery_timeout = timeout;
        self
    }

    /// Snapshot path for [`FileWakePolicyStore`].
    #[must_use]
    pub fn policy_store_path(&self) -> &Path {
        &self.policy_store_path
    }

    /// Snapshot path for [`FileDeadLetterStore`].
    #[must_use]
    pub fn dead_letter_store_path(&self) -> &Path {
        &self.dead_letter_store_path
    }

    /// Configured retry policy.
    #[must_use]
    pub const fn retry_policy(&self) -> RetryPolicy {
        self.retry
    }

    /// Configured dead-letter queue capacity.
    #[must_use]
    pub const fn dead_letter_capacity(&self) -> usize {
        self.dead_letter_capacity
    }

    /// Configured per-dispatch delivery timeout budget.
    #[must_use]
    pub const fn delivery_timeout(&self) -> Duration {
        self.delivery_timeout
    }
}

/// Failure opening, configuring, or persisting [`DurableWakeService`] state.
///
/// Messages and `Debug` output name the failure kind only and never include
/// file paths, credentials, raw payloads, or caller-supplied values.
#[derive(Error)]
#[non_exhaustive]
pub enum DurableWakeError {
    /// Configuration was invalid.
    #[error("invalid durable wake configuration: {0}")]
    InvalidConfig(&'static str),
    /// Wake policy configuration or restored state was rejected.
    #[error("wake policy error: {0}")]
    Policy(#[from] WakePolicyError),
    /// Persistent snapshot load or pre-delivery policy save failed.
    #[error(transparent)]
    Store(#[from] WakeStoreError),
    /// No persisted dead-letter record matched the requested event id.
    #[error("dead-letter record not found")]
    DeadLetterNotFound,
    /// Delivery failed and persisting the sanitized dead-letter record failed.
    ///
    /// `record` preserves the sanitized dead-letter entry so callers never
    /// silently lose it. When `policy_rolled_back` is `true`, the wake was
    /// guaranteed undelivered and the policy snapshot was rolled back on disk;
    /// when `false`, the policy entry remains committed on disk (either
    /// because delivery was [`FailureClass::Uncertain`] or because rollback
    /// persistence also failed).
    #[error(
        "failed to persist dead-letter record (policy_rolled_back={policy_rolled_back}): {source}"
    )]
    DeadLetterPersist {
        /// Sanitized dead-letter record that could not be persisted on disk.
        record: Box<DeadLetterRecord>,
        /// Whether the admitted policy snapshot was rolled back on disk.
        policy_rolled_back: bool,
        /// Underlying dead-letter store failure.
        #[source]
        source: WakeStoreError,
    },
    /// Replay delivery succeeded, but persisting removal of the dead-letter
    /// record failed.
    ///
    /// `receipt` confirms remote delivery succeeded while the record remains
    /// preserved in the local dead-letter store.
    #[error("replay delivered but failed to persist dead-letter removal: {source}")]
    ReplayAckPersist {
        /// Confirmed delivery receipt from the sink.
        receipt: WakeSinkReceipt,
        /// Underlying dead-letter store failure.
        #[source]
        source: WakeStoreError,
    },
}

impl fmt::Debug for DurableWakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => formatter
                .debug_tuple("InvalidConfig")
                .field(message)
                .finish(),
            Self::Policy(error) => formatter.debug_tuple("Policy").field(error).finish(),
            Self::Store(error) => formatter.debug_tuple("Store").field(error).finish(),
            Self::DeadLetterNotFound => formatter.write_str("DeadLetterNotFound"),
            Self::DeadLetterPersist {
                record,
                policy_rolled_back,
                source,
            } => formatter
                .debug_struct("DeadLetterPersist")
                .field("failure_class", &record.failure_class)
                .field("attempts", &record.attempts)
                .field("last_error_code", &record.last_error_code)
                .field("policy_rolled_back", policy_rolled_back)
                .field("source", source)
                .finish_non_exhaustive(),
            Self::ReplayAckPersist { source, .. } => formatter
                .debug_struct("ReplayAckPersist")
                .field("source", source)
                .finish_non_exhaustive(),
        }
    }
}

/// Result of one [`DurableWakeService::dispatch`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeServiceOutcome {
    /// Policy denied the wake. The sink was not called and no dead letter was
    /// recorded.
    Denied(WakeDenyReason),
    /// Policy admitted the wake, policy state was persisted, and the sink
    /// confirmed delivery within the retry budget.
    Delivered {
        /// Confirmed delivery receipt from the sink.
        receipt: WakeSinkReceipt,
        /// Total attempts made (`1..=retry.max_attempts()`).
        attempts: usize,
    },
    /// Policy admitted the wake and persisted policy state, but delivery
    /// failed permanently or exhausted retries and was persisted to the
    /// dead-letter store.
    DeadLettered {
        /// The last sink error observed.
        error: WakeSinkError,
        /// Total attempts made.
        attempts: usize,
        /// The sanitized dead-letter record persisted on disk.
        record: Box<DeadLetterRecord>,
    },
}

impl WakeServiceOutcome {
    /// Stable snake_case token for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Denied(reason) => reason.code(),
            Self::Delivered { .. } => "delivered",
            Self::DeadLettered { .. } => "dead_lettered",
        }
    }
}

/// Result of one [`DurableWakeService::replay_dead_letter`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeReplayOutcome {
    /// Replay succeeded and the record was atomically removed from the
    /// dead-letter store on disk.
    Delivered {
        /// Id of the dead-letter record that was replayed and removed.
        record_id: u64,
        /// Confirmed delivery receipt from the sink.
        receipt: WakeSinkReceipt,
        /// Total attempts made during replay.
        attempts: usize,
    },
    /// Replay failed; the dead-letter record remains preserved on disk.
    Failed {
        /// Id of the dead-letter record that remains on disk.
        record_id: u64,
        /// The last sink error observed during replay.
        error: WakeSinkError,
        /// Total attempts made during replay.
        attempts: usize,
        /// The dead-letter record still preserved on disk.
        record: Box<DeadLetterRecord>,
    },
}

impl WakeReplayOutcome {
    /// Stable snake_case token for this replay outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Delivered { .. } => "delivered",
            Self::Failed { .. } => "failed",
        }
    }
}

/// Path-free, secret-free commit observability for both stores behind a
/// [`DurableWakeService`].
///
/// Each field counts synced appends and published checkpoints on this
/// service instance. A separate counter tracks directory sync warnings
/// after a checkpoint rename.
/// Counters start at zero when the service is opened and are not persisted.
/// The type holds only counters and coarse outcome tags, so it is safe to
/// log or export as telemetry.
///
/// Marked `non_exhaustive`, matching [`WakeStoreMetrics`]. Crates outside
/// `vyane-service` can read the public fields and build the zero value with
/// [`Default`]. They cannot construct a value with a struct literal, so adding
/// a field later does not break them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DurableWakeMetrics {
    /// Commit metrics for the wake policy (dedup and storm) snapshot store.
    pub policy: WakeStoreMetrics,
    /// Commit metrics for the dead-letter snapshot store.
    pub dead_letter: WakeStoreMetrics,
}

impl DurableWakeMetrics {
    /// Commit metrics for the wake policy snapshot store.
    #[must_use]
    pub const fn policy(&self) -> WakeStoreMetrics {
        self.policy
    }

    /// Commit metrics for the dead-letter snapshot store.
    #[must_use]
    pub const fn dead_letter(&self) -> WakeStoreMetrics {
        self.dead_letter
    }
}

/// Opt-in, restart-safe wake delivery facade composing [`WakePolicy`],
/// [`FileWakePolicyStore`], [`RetryingWakeSink`], and [`FileDeadLetterStore`].
pub struct DurableWakeService {
    policy_config: WakePolicyConfig,
    policy: WakePolicy,
    policy_store: FileWakePolicyStore,
    dead_letter_store: FileDeadLetterStore,
    retry_policy: RetryPolicy,
    delivery_timeout: Duration,
    sleeper: Arc<dyn WakeSleeper>,
}

impl fmt::Debug for DurableWakeService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableWakeService")
            .field("dedup_len", &self.policy.dedup_len())
            .field("storm_keys", &self.policy.storm_keys())
            .field("dead_letter_len", &self.dead_letter_store.len())
            .field("retry_policy", &self.retry_policy)
            .field("delivery_timeout", &self.delivery_timeout)
            .finish_non_exhaustive()
    }
}

impl DurableWakeService {
    /// Open or restore a durable wake service from `config` as of `now`.
    ///
    /// Missing snapshot files start empty without creating files eagerly. Any
    /// existing corrupt, oversized, wrong-schema, symlinked, or non-private
    /// snapshot file fails closed and is never silently wiped.
    pub fn open(config: DurableWakeConfig, now: DateTime<Utc>) -> Result<Self, DurableWakeError> {
        if config.policy_store_path.as_os_str().is_empty() {
            return Err(DurableWakeError::InvalidConfig(
                "policy_store_path must not be empty",
            ));
        }
        if config.dead_letter_store_path.as_os_str().is_empty() {
            return Err(DurableWakeError::InvalidConfig(
                "dead_letter_store_path must not be empty",
            ));
        }
        if config.policy_store_path == config.dead_letter_store_path {
            return Err(DurableWakeError::InvalidConfig(
                "policy and dead-letter store paths must be distinct",
            ));
        }
        if config.delivery_timeout.is_zero() || config.delivery_timeout > MAX_WAKE_DELIVERY_TIMEOUT
        {
            return Err(DurableWakeError::InvalidConfig(
                "delivery_timeout is out of range",
            ));
        }

        let mut policy = WakePolicy::new(config.policy.clone())?;
        let policy_store = FileWakePolicyStore::new(config.policy_store_path);
        let _ = policy_store.load_into(&mut policy, now)?;
        let dead_letter_store =
            FileDeadLetterStore::load(config.dead_letter_store_path, config.dead_letter_capacity)?;

        Ok(Self {
            policy_config: config.policy,
            policy,
            policy_store,
            dead_letter_store,
            retry_policy: config.retry,
            delivery_timeout: config.delivery_timeout,
            sleeper: Arc::new(TokioWakeSleeper),
        })
    }

    /// Inject a custom [`WakeSleeper`] (for example, a deterministic mock in
    /// tests).
    #[must_use]
    pub fn with_sleeper(mut self, sleeper: Arc<dyn WakeSleeper>) -> Self {
        self.sleeper = sleeper;
        self
    }

    /// Snapshot all persisted dead-letter records from oldest to newest.
    #[must_use]
    pub fn dead_letters(&self) -> Vec<DeadLetterRecord> {
        self.dead_letter_store.list()
    }

    /// Number of persisted dead-letter records currently retained.
    #[must_use]
    pub fn dead_letter_len(&self) -> usize {
        self.dead_letter_store.len()
    }

    /// Total dead-letter records evicted due to queue capacity limits.
    #[must_use]
    pub fn dead_letter_evicted_count(&self) -> u64 {
        self.dead_letter_store.queue().evicted_count()
    }

    /// Path-free, secret-free summary of the dead-letter records still retained.
    ///
    /// Delegates to [`FileDeadLetterStore::summary`]. Counts and timestamp
    /// bounds describe only retained records. Evicted records, snapshot paths,
    /// envelopes, and error text are not included. Calling it does not read or
    /// write a snapshot and does not change [`Self::store_metrics`].
    #[must_use]
    pub fn dead_letter_summary(&self) -> DeadLetterSummary {
        self.dead_letter_store.summary()
    }

    /// Number of idempotency keys currently remembered by the policy.
    #[must_use]
    pub fn policy_dedup_len(&self) -> usize {
        self.policy.dedup_len()
    }

    /// Number of `(target, category)` storm windows currently tracked.
    #[must_use]
    pub fn policy_storm_keys(&self) -> usize {
        self.policy.storm_keys()
    }

    /// Path-free, secret-free commit metrics for the policy and dead-letter
    /// snapshot stores since this service was opened.
    #[must_use]
    pub fn store_metrics(&self) -> DurableWakeMetrics {
        DurableWakeMetrics {
            policy: self.policy_store.metrics(),
            dead_letter: self.dead_letter_store.metrics(),
        }
    }

    /// Evaluate policy for `request` at `now`, persist admitted policy state,
    /// deliver through [`RetryingWakeSink`], and persist any terminal failure
    /// as a sanitized dead-letter record.
    ///
    /// # Durability semantics
    ///
    /// * **Policy denied:** returns `Ok(WakeServiceOutcome::Denied(_))`; the
    ///   sink is not called and neither store is modified.
    /// * **Pre-delivery policy save failure:** rolls back in-memory policy
    ///   state, skips the sink, and returns `Err(DurableWakeError::Store(_))`.
    ///   The caller may safely retry the request.
    /// * **Delivery succeeded:** returns
    ///   `Ok(WakeServiceOutcome::Delivered { .. })` with the admitted policy
    ///   entry committed on disk.
    /// * **Delivery failed and dead-letter persisted:** returns
    ///   `Ok(WakeServiceOutcome::DeadLettered { .. })`; the policy entry stays
    ///   committed on disk and the sanitized record is durably queued for
    ///   [`Self::replay_dead_letter`].
    /// * **Delivery failed and dead-letter persistence failed:** returns
    ///   `Err(DurableWakeError::DeadLetterPersist { record, policy_rolled_back, source })`,
    ///   preserving the sanitized `record` instead of silently dropping it and
    ///   separating this outcome from pre-delivery [`DurableWakeError::Store`]
    ///   failures:
    ///   * For definitely-undelivered failure classes
    ///     ([`FailureClass::Transient`] and [`FailureClass::Permanent`]), the
    ///     service attempts to restore and re-save the pre-dispatch policy
    ///     snapshot. `policy_rolled_back` is `true` iff that rollback save
    ///     succeeds, keeping memory and disk synchronized so a retry is
    ///     admitted instead of denied as `Duplicate`. If the rollback save
    ///     fails, `policy_rolled_back` is `false` and in-memory policy stays
    ///     matched to the committed on-disk snapshot.
    ///   * For [`FailureClass::Uncertain`], delivery may already have
    ///     succeeded, so policy is never rolled back
    ///     (`policy_rolled_back == false`) to prevent duplicate wake storms
    ///     across retries or restarts.
    pub async fn dispatch(
        &mut self,
        request: &WakeRequest<'_>,
        now: DateTime<Utc>,
        sink: Arc<dyn WakeSink>,
    ) -> Result<WakeServiceOutcome, DurableWakeError> {
        let prior_state = self.policy.export_state();
        match self.policy.evaluate(request, now) {
            WakeDecision::Deny { reason } => {
                tracing::info!(
                    outcome = "denied",
                    reason = reason.code(),
                    "durable wake dispatch"
                );
                return Ok(WakeServiceOutcome::Denied(reason));
            }
            WakeDecision::Allow => {}
        }

        let retrying = match self.build_retrying_sink(sink, now) {
            Ok(retrying) => retrying,
            Err(error) => {
                self.restore_policy_snapshot(prior_state);
                return Err(error);
            }
        };

        // Sync the admission (or its compacted checkpoint) before delivery.
        // Both dedup and cooldown are one log record, including on restart.
        if let Err(error) = self.policy_store.save(&self.policy) {
            self.restore_policy_snapshot(prior_state);
            return Err(DurableWakeError::Store(error));
        }

        let wake_dispatch = WakeDispatch {
            sender: request.sender.to_string(),
            target: request.target.to_string(),
            envelope: request.envelope.clone(),
            transport_idempotency_key: request.envelope.idempotency_key.clone(),
            deadline: Instant::now() + self.delivery_timeout,
        };

        match retrying.deliver_with_retry(&wake_dispatch).await {
            WakeRetryOutcome::Delivered { receipt, attempts } => {
                tracing::info!(outcome = "delivered", attempts, "durable wake dispatch");
                Ok(WakeServiceOutcome::Delivered { receipt, attempts })
            }
            WakeRetryOutcome::DeadLettered {
                error,
                attempts,
                record,
            } => match self
                .dead_letter_store
                .push_and_save(NewDeadLetter::from((*record).clone()))
            {
                Ok(persisted) => {
                    tracing::warn!(
                        outcome = "dead_lettered",
                        attempts,
                        failure_class = persisted.failure_class.as_str(),
                        error_code = persisted.last_error_code,
                        "durable wake dispatch"
                    );
                    Ok(WakeServiceOutcome::DeadLettered {
                        error,
                        attempts,
                        record: Box::new(persisted),
                    })
                }
                Err(source) => {
                    let rollback_allowed = match record.failure_class {
                        FailureClass::Transient | FailureClass::Permanent => true,
                        FailureClass::Uncertain => false,
                    };
                    let policy_rolled_back = if rollback_allowed {
                        self.try_rollback_policy_snapshot(prior_state)
                    } else {
                        false
                    };
                    tracing::warn!(
                        outcome = "dead_letter_persist_failed",
                        attempts,
                        failure_class = record.failure_class.as_str(),
                        error_code = record.last_error_code,
                        policy_rolled_back,
                        "durable wake dispatch"
                    );
                    Err(DurableWakeError::DeadLetterPersist {
                        record,
                        policy_rolled_back,
                        source,
                    })
                }
            },
        }
    }

    /// Replay the oldest persisted dead-letter record matching `event_id`
    /// through [`RetryingWakeSink`].
    ///
    /// # Durability semantics
    ///
    /// * **Record absent:** returns `Err(DurableWakeError::DeadLetterNotFound)`
    ///   without calling the sink.
    /// * **Replay failed:** the dead-letter record remains preserved in memory
    ///   and on disk, and `Ok(WakeReplayOutcome::Failed { .. })` is returned.
    /// * **Replay succeeded and removal persisted:** the record is atomically
    ///   removed from [`FileDeadLetterStore`] and
    ///   `Ok(WakeReplayOutcome::Delivered { .. })` is returned.
    /// * **Replay succeeded but removal persistence failed:** returns
    ///   `Err(DurableWakeError::ReplayAckPersist { receipt, source })` so the
    ///   caller receives the confirmed [`WakeSinkReceipt`] and knows remote
    ///   delivery succeeded while the record remains preserved in the local
    ///   dead-letter store.
    pub async fn replay_dead_letter(
        &mut self,
        event_id: &str,
        now: DateTime<Utc>,
        sink: Arc<dyn WakeSink>,
    ) -> Result<WakeReplayOutcome, DurableWakeError> {
        let Some(record) = self
            .dead_letter_store
            .take_for_replay(event_id)
            .into_iter()
            .next()
        else {
            return Err(DurableWakeError::DeadLetterNotFound);
        };

        let dispatch = record.to_dispatch(Instant::now() + self.delivery_timeout);
        let retrying = self.build_retrying_sink(sink, now)?;

        match retrying.deliver_with_retry(&dispatch).await {
            WakeRetryOutcome::Delivered { receipt, attempts } => {
                if let Err(source) = self.dead_letter_store.remove(record.id) {
                    tracing::warn!(
                        outcome = "replay_ack_persist_failed",
                        attempts,
                        "durable wake replay"
                    );
                    return Err(DurableWakeError::ReplayAckPersist { receipt, source });
                }
                tracing::info!(outcome = "delivered", attempts, "durable wake replay");
                Ok(WakeReplayOutcome::Delivered {
                    record_id: record.id,
                    receipt,
                    attempts,
                })
            }
            WakeRetryOutcome::DeadLettered {
                error, attempts, ..
            } => {
                tracing::warn!(
                    outcome = "failed",
                    attempts,
                    error_code = error.code(),
                    "durable wake replay"
                );
                Ok(WakeReplayOutcome::Failed {
                    record_id: record.id,
                    error,
                    attempts,
                    record: Box::new(record),
                })
            }
        }
    }

    fn build_retrying_sink(
        &self,
        sink: Arc<dyn WakeSink>,
        now: DateTime<Utc>,
    ) -> Result<RetryingWakeSink, DurableWakeError> {
        Ok(RetryingWakeSink::new(sink, self.retry_policy, 1)
            .map_err(WakeStoreError::Capacity)?
            .with_sleeper(Arc::clone(&self.sleeper))
            .with_clock(move || now))
    }

    fn rebuild_policy_snapshot(&self, snapshot: WakePolicyState) -> Option<WakePolicy> {
        let mut rebuilt = WakePolicy::new(self.policy_config.clone()).ok()?;
        if let Some(high_water) = snapshot.high_water {
            rebuilt.restore_state(snapshot, high_water).ok()?;
        }
        Some(rebuilt)
    }

    fn restore_policy_snapshot(&mut self, prior: WakePolicyState) {
        if let Some(rebuilt) = self.rebuild_policy_snapshot(prior) {
            self.policy = rebuilt;
        }
    }

    fn try_rollback_policy_snapshot(&mut self, prior: WakePolicyState) -> bool {
        let Some(rebuilt) = self.rebuild_policy_snapshot(prior) else {
            return false;
        };
        if self.policy_store.save(&rebuilt).is_ok() {
            self.policy = rebuilt;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[tokio::test]
    async fn write_path_wake_appends_before_delivery_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = config_in(&dir, 4);
        let mut service = DurableWakeService::open(config.clone(), at(0)).unwrap();
        let sink = ScriptedSink::new(vec![]);
        let mut previous = Vec::new();
        for id in ["one", "two", "three", "four"] {
            let env = envelope(id, id);
            let request = WakeRequest {
                sender: "planner",
                target: "reviewer",
                envelope: &env,
            };
            assert!(matches!(
                service
                    .dispatch(&request, at(0), sink.clone())
                    .await
                    .unwrap(),
                WakeServiceOutcome::Delivered { .. }
            ));
            let next = std::fs::read(config.policy_store_path()).unwrap();
            assert!(next.starts_with(&previous));
            previous = next;
        }
        drop(service);
        let mut reopened = DurableWakeService::open(config, at(1)).unwrap();
        for id in ["one", "four", "five"] {
            let env = envelope(id, id);
            let request = WakeRequest {
                sender: "planner",
                target: "reviewer",
                envelope: &env,
            };
            assert!(matches!(
                reopened
                    .dispatch(&request, at(1), sink.clone())
                    .await
                    .unwrap(),
                WakeServiceOutcome::Denied(_)
            ));
        }
        assert_eq!(sink.calls(), 4);
    }

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};

    use async_trait::async_trait;
    use chrono::TimeZone;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use vyane_broker::{
        DEAD_LETTER_STORE_VERSION, ValidatedWakeEnvelope, WAKE_MESSAGE_KIND, WakeAllowlist,
        WakeCategory, WakeEnvelope, WebhookWakeSink, WebhookWakeSinkConfig,
    };
    use vyane_core::{SecureTarget, private_problem};

    use super::*;
    use crate::test_support::capture_tracing;

    const BEARER_CANARY: &str = "whsec_durable_wake_canary_9a3f";
    const BODY_CANARY: &str = "raw-secret-response-body-do-not-leak-7e2c";
    const EVENT_CANARY: &str = "secret-event-canary-8b1d";

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + seconds, 0).unwrap()
    }

    fn envelope(event_id: &str, key: &str) -> ValidatedWakeEnvelope {
        WakeEnvelope {
            idempotency_key: key.to_string(),
            message_kind: WAKE_MESSAGE_KIND.to_string(),
            event_id: event_id.to_string(),
            event_type: "run_finished".to_string(),
            source_label: "local-runner".to_string(),
            occurred_at: "2026-01-02T03:04:05Z".to_string(),
            category: "decision".to_string(),
            summary: "A run needs a decision".to_string(),
        }
        .validate()
        .unwrap()
    }

    fn default_policy_config(storm_max_events: usize) -> WakePolicyConfig {
        let allowlist = WakeAllowlist::new()
            .allow("planner", "reviewer", WakeCategory::Decision)
            .unwrap();
        let mut config = WakePolicyConfig::new(allowlist);
        config.dedup_window = Duration::from_secs(60 * 60);
        config.storm_window = Duration::from_secs(5 * 60);
        config.storm_max_events = storm_max_events;
        config
    }

    fn config_in(dir: &TempDir, storm_max_events: usize) -> DurableWakeConfig {
        DurableWakeConfig::new(
            dir.path().join("wake-policy.json"),
            dir.path().join("wake-dead-letters.json"),
            default_policy_config(storm_max_events),
        )
        .with_retry_policy(RetryPolicy::new(3, 100, 1_000).unwrap())
        .with_dead_letter_capacity(16)
    }

    #[derive(Default)]
    struct RecordingSleeper {
        sleeps: Mutex<Vec<Duration>>,
    }

    impl RecordingSleeper {
        fn recorded(&self) -> Vec<Duration> {
            self.sleeps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    #[async_trait]
    impl WakeSleeper for RecordingSleeper {
        async fn sleep(&self, duration: Duration) {
            self.sleeps
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(duration);
        }
    }

    struct ScriptedSink {
        calls: AtomicUsize,
        script: Mutex<VecDeque<Result<(), WakeSinkError>>>,
        transport_keys: Mutex<Vec<String>>,
    }

    impl ScriptedSink {
        fn new(script: Vec<Result<(), WakeSinkError>>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                script: Mutex::new(script.into()),
                transport_keys: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn transport_keys(&self) -> Vec<String> {
            self.transport_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    #[async_trait]
    impl WakeSink for ScriptedSink {
        fn name(&self) -> &str {
            "scripted"
        }

        async fn deliver(&self, dispatch: &WakeDispatch) -> Result<WakeSinkReceipt, WakeSinkError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.transport_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(dispatch.transport_idempotency_key.clone());
            let next = self
                .script
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
                .unwrap_or(Ok(()));
            next.map(|()| WakeSinkReceipt {
                destination_scope: "scripted".into(),
                external_id: dispatch.transport_idempotency_key.clone(),
            })
        }
    }

    fn try_symlink(target: &Path, link: &Path) -> Option<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).ok()
        }
    }

    #[tokio::test]
    async fn allow_deliver_restart_enforces_dedup_and_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let sleeper = Arc::new(RecordingSleeper::default());
        let sink = ScriptedSink::new(vec![Ok(()), Ok(())]);

        let mut service = DurableWakeService::open(config_in(&dir, 2), at(0))
            .unwrap()
            .with_sleeper(sleeper.clone());
        assert_eq!(service.policy_dedup_len(), 0);
        assert_eq!(service.dead_letter_len(), 0);

        let env1 = envelope("evt-1", "evt-1");
        let req1 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env1,
        };
        let outcome1 = service
            .dispatch(&req1, at(0), Arc::clone(&sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            outcome1,
            WakeServiceOutcome::Delivered { attempts: 1, .. }
        ));

        let env2 = envelope("evt-2", "evt-2");
        let req2 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env2,
        };
        let outcome2 = service
            .dispatch(&req2, at(10), Arc::clone(&sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            outcome2,
            WakeServiceOutcome::Delivered { attempts: 1, .. }
        ));
        assert_eq!(sink.calls(), 2);
        assert_eq!(
            private_problem(
                SecureTarget::Path(&dir.path().join("wake-policy.json")),
                None,
                false
            )
            .unwrap(),
            None
        );

        // Simulate daemon restart by dropping and reopening from the same files.
        drop(service);

        let sink_after = ScriptedSink::new(vec![Ok(())]);
        let mut restarted = DurableWakeService::open(config_in(&dir, 2), at(20))
            .unwrap()
            .with_sleeper(sleeper);
        assert_eq!(restarted.policy_dedup_len(), 2);
        assert_eq!(restarted.policy_storm_keys(), 1);

        // Same event_id/idempotency_key is denied as Duplicate after restart.
        let dup_outcome = restarted
            .dispatch(&req1, at(30), Arc::clone(&sink_after) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert_eq!(
            dup_outcome,
            WakeServiceOutcome::Denied(WakeDenyReason::Duplicate)
        );
        assert_eq!(sink_after.calls(), 0);
        assert!(restarted.dead_letters().is_empty());

        // A distinct event inside the 5-minute storm window hits cooldown/rate limit.
        let env3 = envelope("evt-3", "evt-3");
        let req3 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env3,
        };
        let limited = restarted
            .dispatch(&req3, at(30), Arc::clone(&sink_after) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            limited,
            WakeServiceOutcome::Denied(WakeDenyReason::RateLimited { retry_after })
                if !retry_after.is_zero()
        ));
        assert_eq!(sink_after.calls(), 0);
        assert!(restarted.dead_letters().is_empty());

        // Once the storm window passes, evt-3 is admitted and delivered.
        let admitted = restarted
            .dispatch(
                &req3,
                at(5 * 60 + 11),
                Arc::clone(&sink_after) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap();
        assert!(matches!(
            admitted,
            WakeServiceOutcome::Delivered { attempts: 1, .. }
        ));
        assert_eq!(sink_after.calls(), 1);
    }

    #[tokio::test]
    async fn denied_requests_never_call_sink_or_pollute_dlq() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = DurableWakeService::open(config_in(&dir, 2), at(0)).unwrap();
        let sink = ScriptedSink::new(vec![Ok(())]);
        let env = envelope("evt-unauthorized", "evt-unauthorized");
        let req = WakeRequest {
            sender: "stranger",
            target: "reviewer",
            envelope: &env,
        };

        let outcome = service
            .dispatch(&req, at(5), Arc::clone(&sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            WakeServiceOutcome::Denied(WakeDenyReason::NotAllowed)
        );
        assert_eq!(sink.calls(), 0);
        assert!(service.dead_letters().is_empty());
        assert!(!dir.path().join("wake-policy.json").exists());
        assert!(!dir.path().join("wake-dead-letters.json").exists());
    }

    #[tokio::test]
    async fn transient_retry_uses_sleeper_and_succeeds_without_dlq() {
        let dir = tempfile::tempdir().unwrap();
        let sleeper = Arc::new(RecordingSleeper::default());
        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0))
            .unwrap()
            .with_sleeper(sleeper.clone());
        let sink = ScriptedSink::new(vec![
            Err(WakeSinkError::Retryable {
                code: "wake_sink_unavailable",
                retry_after: None,
            }),
            Err(WakeSinkError::Retryable {
                code: "wake_sink_throttled",
                retry_after: Some(Duration::from_millis(350)),
            }),
            Ok(()),
        ]);
        let env = envelope("evt-flaky", "key-flaky");
        let req = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env,
        };

        let outcome = service
            .dispatch(&req, at(1), Arc::clone(&sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            WakeServiceOutcome::Delivered { attempts: 3, .. }
        ));
        assert_eq!(sink.calls(), 3);
        assert_eq!(
            sink.transport_keys(),
            vec!["key-flaky", "key-flaky", "key-flaky"]
        );
        assert_eq!(
            sleeper.recorded(),
            vec![Duration::from_millis(100), Duration::from_millis(350)]
        );
        assert!(service.dead_letters().is_empty());
    }

    #[tokio::test]
    async fn delivery_failure_persists_dlq_across_restart_and_replay_removes_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let sleeper = Arc::new(RecordingSleeper::default());
        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0))
            .unwrap()
            .with_sleeper(sleeper.clone());

        // Exhaust transient retries for evt-1 (3 attempts).
        let failing_transient = ScriptedSink::new(vec![
            Err(WakeSinkError::Retryable {
                code: "wake_sink_server_error",
                retry_after: None,
            }),
            Err(WakeSinkError::Retryable {
                code: "wake_sink_server_error",
                retry_after: None,
            }),
            Err(WakeSinkError::Retryable {
                code: "wake_sink_server_error",
                retry_after: None,
            }),
        ]);
        let env1 = envelope("evt-1", "key-1");
        let req1 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env1,
        };
        let out1 = service
            .dispatch(
                &req1,
                at(10),
                Arc::clone(&failing_transient) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap();
        let record1_id = match out1 {
            WakeServiceOutcome::DeadLettered {
                attempts, record, ..
            } => {
                assert_eq!(attempts, 3);
                assert_eq!(record.failure_class, FailureClass::Transient);
                assert_eq!(record.last_error_code, "wake_sink_server_error");
                record.id
            }
            other => panic!("expected dead-lettered outcome, got {other:?}"),
        };
        assert_eq!(failing_transient.calls(), 3);
        assert_eq!(
            sleeper.recorded(),
            vec![Duration::from_millis(100), Duration::from_millis(200)]
        );

        // Permanent rejection for evt-2 fails fast (1 attempt, no extra sleeps).
        let failing_perm = ScriptedSink::new(vec![Err(WakeSinkError::Rejected {
            code: "wake_sink_rejected",
        })]);
        let env2 = envelope("evt-2", "key-2");
        let req2 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env2,
        };
        let out2 = service
            .dispatch(
                &req2,
                at(15),
                Arc::clone(&failing_perm) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap();
        assert!(matches!(
            out2,
            WakeServiceOutcome::DeadLettered { attempts: 1, .. }
        ));
        assert_eq!(failing_perm.calls(), 1);
        assert_eq!(
            private_problem(
                SecureTarget::Path(&dir.path().join("wake-dead-letters.json")),
                None,
                false
            )
            .unwrap(),
            None
        );

        // Drop and reopen: both dead letters survive restart.
        drop(service);
        let mut restarted = DurableWakeService::open(config_in(&dir, 4), at(20))
            .unwrap()
            .with_sleeper(sleeper);
        let restored = restarted.dead_letters();
        assert_eq!(restored.len(), 2);
        assert_eq!(restored[0].id, record1_id);
        assert_eq!(restored[0].envelope.event_id, "evt-1");
        assert_eq!(restored[1].envelope.event_id, "evt-2");

        // Replay evt-1 succeeds -> atomically removed on disk, evt-2 remains.
        let healthy = ScriptedSink::new(vec![Ok(())]);
        let replay = restarted
            .replay_dead_letter("evt-1", at(30), Arc::clone(&healthy) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            replay,
            WakeReplayOutcome::Delivered {
                record_id,
                attempts: 1,
                ..
            } if record_id == record1_id
        ));
        assert_eq!(healthy.calls(), 1);
        assert_eq!(healthy.transport_keys(), vec!["key-1"]);
        assert_eq!(restarted.dead_letter_len(), 1);
        assert_eq!(restarted.dead_letters()[0].envelope.event_id, "evt-2");

        // Restart again: evt-1 is gone on disk and evt-2 is still persisted.
        drop(restarted);
        let disk = std::fs::read_to_string(dir.path().join("wake-dead-letters.json")).unwrap();
        assert!(!disk.contains("evt-1"), "replayed event remained on disk");
        assert!(disk.contains("evt-2"));

        let mut after_replay = DurableWakeService::open(config_in(&dir, 4), at(40)).unwrap();
        assert_eq!(after_replay.dead_letter_len(), 1);
        assert_eq!(after_replay.dead_letters()[0].envelope.event_id, "evt-2");

        // Replaying an absent event fails with DeadLetterNotFound without echoing the id.
        let err = after_replay
            .replay_dead_letter(
                EVENT_CANARY,
                at(45),
                Arc::clone(&healthy) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DurableWakeError::DeadLetterNotFound));
        assert!(!err.to_string().contains(EVENT_CANARY));
        assert!(!format!("{err:?}").contains(EVENT_CANARY));
    }

    #[tokio::test]
    async fn failed_replay_preserves_dead_letter_on_disk_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let sleeper = Arc::new(RecordingSleeper::default());
        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0))
            .unwrap()
            .with_sleeper(sleeper.clone());

        let reject_sink = ScriptedSink::new(vec![Err(WakeSinkError::Rejected {
            code: "wake_sink_rejected",
        })]);
        let env = envelope("evt-stuck", "key-stuck");
        let req = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env,
        };
        let out = service
            .dispatch(&req, at(5), Arc::clone(&reject_sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(out, WakeServiceOutcome::DeadLettered { .. }));

        // Replay fails: dead letter must remain in memory AND on disk.
        let still_failing = ScriptedSink::new(vec![Err(WakeSinkError::Uncertain {
            code: "wake_sink_uncertain",
        })]);
        let failed = service
            .replay_dead_letter(
                "evt-stuck",
                at(10),
                Arc::clone(&still_failing) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap();
        assert!(matches!(
            failed,
            WakeReplayOutcome::Failed {
                attempts: 1,
                error: WakeSinkError::Uncertain {
                    code: "wake_sink_uncertain"
                },
                ..
            }
        ));
        assert_eq!(service.dead_letter_len(), 1);
        drop(service);

        let mut reopened = DurableWakeService::open(config_in(&dir, 4), at(15))
            .unwrap()
            .with_sleeper(sleeper);
        assert_eq!(reopened.dead_letter_len(), 1);
        assert_eq!(reopened.dead_letters()[0].envelope.event_id, "evt-stuck");

        // Now a healthy replay clears it.
        let ok_sink = ScriptedSink::new(vec![Ok(())]);
        let ok = reopened
            .replay_dead_letter(
                "evt-stuck",
                at(20),
                Arc::clone(&ok_sink) as Arc<dyn WakeSink>,
            )
            .await
            .unwrap();
        assert!(matches!(ok, WakeReplayOutcome::Delivered { .. }));
        assert_eq!(reopened.dead_letter_len(), 0);
    }

    #[tokio::test]
    async fn corrupt_and_wrong_schema_stores_fail_closed_without_wiping() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("wake-policy.json");
        let dlq_path = dir.path().join("wake-dead-letters.json");

        // Create valid private snapshots first so permission checks pass.
        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap();
        let reject = ScriptedSink::new(vec![Err(WakeSinkError::Rejected {
            code: "wake_sink_rejected",
        })]);
        let env = envelope("evt-1", "key-1");
        let req = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env,
        };
        service
            .dispatch(&req, at(1), Arc::clone(&reject) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        drop(service);

        // Corrupt policy snapshot in-place (preserving private permissions).
        let corrupt = b"{\"schema\":\"vyane.broker.wake_policy\",\"broken";
        std::fs::write(&policy_path, corrupt).unwrap();
        let err = DurableWakeService::open(config_in(&dir, 4), at(2)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::Malformed("json"))
        ));
        assert_eq!(
            std::fs::read(&policy_path).unwrap(),
            corrupt,
            "corrupted policy file must never be silently wiped"
        );
        // Error text must never leak local snapshot path.
        assert!(!err.to_string().contains("wake-policy.json"));
        assert!(!format!("{err:?}").contains("wake-policy.json"));

        // Fix policy snapshot, corrupt dead-letter snapshot schema version.
        std::fs::remove_file(&policy_path).unwrap();
        let mut dlq_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&dlq_path).unwrap()).unwrap();
        dlq_json["version"] = serde_json::Value::from(DEAD_LETTER_STORE_VERSION + 99);
        let tampered_dlq = serde_json::to_vec(&dlq_json).unwrap();
        std::fs::write(&dlq_path, &tampered_dlq).unwrap();

        let err = DurableWakeService::open(config_in(&dir, 4), at(3)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::Schema)
        ));
        assert_eq!(
            std::fs::read(&dlq_path).unwrap(),
            tampered_dlq,
            "corrupted dead-letter file must never be silently wiped"
        );
    }

    #[tokio::test]
    async fn symlink_and_directory_store_paths_fail_closed_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("wake-policy.json");
        let dlq_path = dir.path().join("wake-dead-letters.json");

        // Directory at policy store path always fails closed on every OS.
        std::fs::create_dir(&policy_path).unwrap();
        let err = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::NotAFile)
        ));
        std::fs::remove_dir(&policy_path).unwrap();

        // Directory at dead-letter store path always fails closed on every OS.
        std::fs::create_dir(&dlq_path).unwrap();
        let err = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::NotAFile)
        ));
        std::fs::remove_dir(&dlq_path).unwrap();

        // Symlink checks (skipped only if unprivileged Windows refuses symlink creation).
        let target_file = dir.path().join("real-target.json");
        std::fs::write(&target_file, b"{}").unwrap();
        if try_symlink(&target_file, &policy_path).is_some() {
            let err = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap_err();
            assert!(matches!(
                err,
                DurableWakeError::Store(WakeStoreError::Symlink)
            ));
            std::fs::remove_file(&policy_path).unwrap();
        }
        if try_symlink(&target_file, &dlq_path).is_some() {
            let err = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap_err();
            assert!(matches!(
                err,
                DurableWakeError::Store(WakeStoreError::Symlink)
            ));
            std::fs::remove_file(&dlq_path).unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_private_store_files_fail_closed_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("wake-policy.json");
        let dlq_path = dir.path().join("wake-dead-letters.json");

        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap();
        let reject = ScriptedSink::new(vec![Err(WakeSinkError::Rejected {
            code: "wake_sink_rejected",
        })]);
        let env = envelope("evt-1", "key-1");
        let req = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env,
        };
        service
            .dispatch(&req, at(1), Arc::clone(&reject) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        drop(service);

        std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = DurableWakeService::open(config_in(&dir, 4), at(2)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::NotPrivate(_))
        ));

        std::fs::set_permissions(&policy_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dlq_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = DurableWakeService::open(config_in(&dir, 4), at(3)).unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::NotPrivate(_))
        ));
    }

    #[tokio::test]
    async fn policy_save_failure_rolls_back_memory_and_skips_sink() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("wake-policy.json");
        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap();

        let ok_sink = ScriptedSink::new(vec![Ok(()), Ok(())]);
        let env1 = envelope("evt-1", "key-1");
        let req1 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env1,
        };
        service
            .dispatch(&req1, at(1), Arc::clone(&ok_sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert_eq!(service.policy_dedup_len(), 1);

        // Replace policy snapshot with a directory so saving evt-2 fails.
        let saved_bytes = std::fs::read(&policy_path).unwrap();
        std::fs::remove_file(&policy_path).unwrap();
        std::fs::create_dir(&policy_path).unwrap();

        let env2 = envelope("evt-2", "key-2");
        let req2 = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env2,
        };
        let err = service
            .dispatch(&req2, at(2), Arc::clone(&ok_sink) as Arc<dyn WakeSink>)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::NotAFile)
        ));
        // Sink must NOT be called and evt-2 must NOT stay burned in dedup memory.
        assert_eq!(ok_sink.calls(), 1);
        assert_eq!(service.policy_dedup_len(), 1);

        // Restore the policy file; evt-2 can now be dispatched cleanly.
        std::fs::remove_dir(&policy_path).unwrap();
        std::fs::write(&policy_path, saved_bytes).unwrap();
        vyane_core::make_private(&policy_path, Some(vyane_core::PRIVATE_FILE_MODE)).unwrap();
        let out = service
            .dispatch(&req2, at(3), Arc::clone(&ok_sink) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert!(matches!(
            out,
            WakeServiceOutcome::Delivered { attempts: 1, .. }
        ));
        assert_eq!(ok_sink.calls(), 2);
    }

    #[test]
    fn invalid_config_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let same = dir.path().join("shared.json");
        let err = DurableWakeService::open(
            DurableWakeConfig::new(&same, &same, default_policy_config(2)),
            at(0),
        )
        .unwrap_err();
        assert!(matches!(err, DurableWakeError::InvalidConfig(_)));

        let err = DurableWakeService::open(
            DurableWakeConfig::new("", dir.path().join("dlq.json"), default_policy_config(2)),
            at(0),
        )
        .unwrap_err();
        assert!(matches!(err, DurableWakeError::InvalidConfig(_)));

        let err = DurableWakeService::open(
            config_in(&dir, 2).with_delivery_timeout(Duration::ZERO),
            at(0),
        )
        .unwrap_err();
        assert!(matches!(err, DurableWakeError::InvalidConfig(_)));

        let err = DurableWakeService::open(
            config_in(&dir, 2)
                .with_delivery_timeout(MAX_WAKE_DELIVERY_TIMEOUT + Duration::from_secs(1)),
            at(0),
        )
        .unwrap_err();
        assert!(matches!(err, DurableWakeError::InvalidConfig(_)));

        let err = DurableWakeService::open(config_in(&dir, 2).with_dead_letter_capacity(0), at(0))
            .unwrap_err();
        assert!(matches!(
            err,
            DurableWakeError::Store(WakeStoreError::Capacity(_))
        ));
    }

    #[test]
    fn zero_secret_token_path_or_raw_body_leakage_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let logs = capture_tracing(|| {
            runtime.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();

                let server = tokio::spawn(async move {
                    // First request: 401 with raw secret body; second request (replay): 200 OK.
                    for response in [
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            BODY_CANARY.len(),
                            BODY_CANARY
                        ),
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string(),
                    ] {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let mut buf = [0_u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        stream.write_all(response.as_bytes()).await.unwrap();
                        let _ = stream.shutdown().await;
                    }
                });

                let webhook_url = format!("http://{addr}/private-hook-secret-path");
                let webhook_sink = Arc::new(
                    WebhookWakeSink::new(
                        "local-hook",
                        WebhookWakeSinkConfig::new(webhook_url).bearer_token(BEARER_CANARY),
                    )
                    .unwrap(),
                );

                let cfg = config_in(&dir, 4);
                let cfg_debug = format!("{cfg:?}");
                assert!(!cfg_debug.contains("wake-policy.json"), "{cfg_debug}");
                assert!(!cfg_debug.contains("wake-dead-letters.json"), "{cfg_debug}");

                let mut service = DurableWakeService::open(cfg, at(0)).unwrap();
                let svc_debug = format!("{service:?}");
                assert!(!svc_debug.contains("wake-policy.json"), "{svc_debug}");
                assert!(!svc_debug.contains("wake-dead-letters.json"), "{svc_debug}");

                let env = envelope("evt-webhook", "key-webhook");
                let req = WakeRequest {
                    sender: "planner",
                    target: "reviewer",
                    envelope: &env,
                };

                let out = service
                    .dispatch(&req, at(1), Arc::clone(&webhook_sink) as Arc<dyn WakeSink>)
                    .await
                    .unwrap();
                let out_debug = format!("{out:?}");
                for secret in [BEARER_CANARY, BODY_CANARY, "private-hook-secret-path"] {
                    assert!(!out_debug.contains(secret), "leaked {secret}: {out_debug}");
                }
                assert!(matches!(
                    out,
                    WakeServiceOutcome::DeadLettered { attempts: 1, .. }
                ));

                for path in [
                    dir.path().join("wake-policy.json"),
                    dir.path().join("wake-dead-letters.json"),
                ] {
                    let disk = std::fs::read_to_string(&path).unwrap();
                    for secret in [BEARER_CANARY, BODY_CANARY, "private-hook-secret-path"] {
                        assert!(!disk.contains(secret), "leaked {secret} on disk: {disk}");
                    }
                }

                // Restart and replay against the now-healthy endpoint.
                drop(service);
                let mut restarted = DurableWakeService::open(config_in(&dir, 4), at(2)).unwrap();
                let replayed = restarted
                    .replay_dead_letter(
                        "evt-webhook",
                        at(3),
                        Arc::clone(&webhook_sink) as Arc<dyn WakeSink>,
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    replayed,
                    WakeReplayOutcome::Delivered { attempts: 1, .. }
                ));
                assert!(restarted.dead_letters().is_empty());

                server.await.unwrap();
            });
        });

        for secret in [
            BEARER_CANARY,
            BODY_CANARY,
            "private-hook-secret-path",
            "wake-policy.json",
            "wake-dead-letters.json",
            "evt-webhook",
        ] {
            assert!(!logs.contains(secret), "leaked {secret} in logs: {logs}");
        }
    }

    struct PolicySabotagingRejectSink {
        policy_path: PathBuf,
        backup_path: PathBuf,
    }

    #[async_trait]
    impl WakeSink for PolicySabotagingRejectSink {
        fn name(&self) -> &str {
            "sabotage"
        }

        async fn deliver(
            &self,
            _dispatch: &WakeDispatch,
        ) -> Result<WakeSinkReceipt, WakeSinkError> {
            std::fs::rename(&self.policy_path, &self.backup_path).unwrap();
            std::fs::create_dir(&self.policy_path).unwrap();
            Err(WakeSinkError::Rejected {
                code: "wake_sink_rejected",
            })
        }
    }

    #[tokio::test]
    async fn dead_letter_persist_rollback_failure_keeps_memory_aligned_with_disk() {
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("wake-policy.json");
        let policy_backup = dir.path().join("wake-policy.json.bak");
        let dlq_path = dir.path().join("wake-dead-letters.json");

        let mut service = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap();
        std::fs::create_dir(&dlq_path).unwrap();

        let env = envelope("evt-double-fail", "key-double-fail");
        let req = WakeRequest {
            sender: "planner",
            target: "reviewer",
            envelope: &env,
        };
        let sink = Arc::new(PolicySabotagingRejectSink {
            policy_path: policy_path.clone(),
            backup_path: policy_backup.clone(),
        });
        let err = service
            .dispatch(&req, at(1), sink as Arc<dyn WakeSink>)
            .await
            .unwrap_err();
        match err {
            DurableWakeError::DeadLetterPersist {
                record,
                policy_rolled_back,
                source,
            } => {
                assert!(
                    !policy_rolled_back,
                    "rollback save failed so policy_rolled_back must be false"
                );
                assert!(matches!(source, WakeStoreError::NotAFile));
                assert_eq!(record.failure_class, FailureClass::Permanent);
                assert_eq!(record.envelope.event_id, "evt-double-fail");
            }
            other => panic!("expected DeadLetterPersist, got {other:?}"),
        }

        // In-memory policy must still match the committed snapshot on disk.
        assert_eq!(service.policy_dedup_len(), 1);
        assert_eq!(service.dead_letter_len(), 0);
        let noop = ScriptedSink::new(vec![Ok(())]);
        let inproc = service
            .dispatch(&req, at(2), Arc::clone(&noop) as Arc<dyn WakeSink>)
            .await
            .unwrap();
        assert_eq!(
            inproc,
            WakeServiceOutcome::Denied(WakeDenyReason::Duplicate)
        );
        assert_eq!(noop.calls(), 0);

        // Restore the committed policy snapshot and verify restart agrees with memory.
        drop(service);
        std::fs::remove_dir(&policy_path).unwrap();
        std::fs::rename(&policy_backup, &policy_path).unwrap();
        std::fs::remove_dir(&dlq_path).unwrap();

        let mut restarted = DurableWakeService::open(config_in(&dir, 4), at(3)).unwrap();
        assert_eq!(restarted.policy_dedup_len(), 1);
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

    #[test]
    fn dead_letter_persist_and_replay_ack_persist_never_leak_secrets_paths_or_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let dlq_path = dir.path().join("wake-dead-letters.json");
        let dlq_backup = dir.path().join("wake-dead-letters.json.bak");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let logs = capture_tracing(|| {
            runtime.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();

                let server = tokio::spawn(async move {
                    for response in [
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            BODY_CANARY.len(),
                            BODY_CANARY
                        ),
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            BODY_CANARY.len(),
                            BODY_CANARY
                        ),
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            .to_string(),
                    ] {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let mut buf = [0_u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        stream.write_all(response.as_bytes()).await.unwrap();
                        let _ = stream.shutdown().await;
                    }
                });

                let webhook_url = format!("http://{addr}/private-hook-secret-path");
                let webhook_sink = Arc::new(
                    WebhookWakeSink::new(
                        "local-hook",
                        WebhookWakeSinkConfig::new(webhook_url).bearer_token(BEARER_CANARY),
                    )
                    .unwrap(),
                );

                let mut service = DurableWakeService::open(config_in(&dir, 4), at(0)).unwrap();
                let env = envelope(EVENT_CANARY, "key-secret-check");
                let req = WakeRequest {
                    sender: "planner",
                    target: "reviewer",
                    envelope: &env,
                };

                // 1. Trigger DeadLetterPersist and inspect Display, Debug, and record.
                std::fs::create_dir(&dlq_path).unwrap();
                let err = service
                    .dispatch(&req, at(1), Arc::clone(&webhook_sink) as Arc<dyn WakeSink>)
                    .await
                    .unwrap_err();
                let err_display = err.to_string();
                let err_debug = format!("{err:?}");
                for secret in [
                    BEARER_CANARY,
                    BODY_CANARY,
                    EVENT_CANARY,
                    "private-hook-secret-path",
                    "wake-policy.json",
                    "wake-dead-letters.json",
                ] {
                    assert!(
                        !err_display.contains(secret),
                        "leaked {secret} in Display: {err_display}"
                    );
                    assert!(
                        !err_debug.contains(secret),
                        "leaked {secret} in Debug: {err_debug}"
                    );
                }
                let record = match err {
                    DurableWakeError::DeadLetterPersist {
                        record,
                        policy_rolled_back: true,
                        ..
                    } => record,
                    other => panic!("expected DeadLetterPersist, got {other:?}"),
                };
                let record_debug = format!("{record:?}");
                for secret in [BEARER_CANARY, BODY_CANARY, "private-hook-secret-path"] {
                    assert!(
                        !record_debug.contains(secret),
                        "leaked {secret} in record Debug: {record_debug}"
                    );
                }

                // 2. Fix DLQ path, dead-letter cleanly, then break DLQ path during replay to test ReplayAckPersist.
                std::fs::remove_dir(&dlq_path).unwrap();
                let out = service
                    .dispatch(&req, at(2), Arc::clone(&webhook_sink) as Arc<dyn WakeSink>)
                    .await
                    .unwrap();
                assert!(matches!(out, WakeServiceOutcome::DeadLettered { .. }));

                std::fs::rename(&dlq_path, &dlq_backup).unwrap();
                std::fs::create_dir(&dlq_path).unwrap();
                let replay_err = service
                    .replay_dead_letter(
                        EVENT_CANARY,
                        at(3),
                        Arc::clone(&webhook_sink) as Arc<dyn WakeSink>,
                    )
                    .await
                    .unwrap_err();
                let replay_display = replay_err.to_string();
                let replay_debug = format!("{replay_err:?}");
                for secret in [
                    BEARER_CANARY,
                    BODY_CANARY,
                    EVENT_CANARY,
                    "private-hook-secret-path",
                    "wake-policy.json",
                    "wake-dead-letters.json",
                ] {
                    assert!(
                        !replay_display.contains(secret),
                        "leaked {secret} in ReplayAckPersist Display: {replay_display}"
                    );
                    assert!(
                        !replay_debug.contains(secret),
                        "leaked {secret} in ReplayAckPersist Debug: {replay_debug}"
                    );
                }
                assert!(matches!(
                    replay_err,
                    DurableWakeError::ReplayAckPersist {
                        source: WakeStoreError::NotAFile,
                        ..
                    }
                ));

                server.await.unwrap();
            });
        });

        for secret in [
            BEARER_CANARY,
            BODY_CANARY,
            EVENT_CANARY,
            "private-hook-secret-path",
            "wake-policy.json",
            "wake-dead-letters.json",
        ] {
            assert!(!logs.contains(secret), "leaked {secret} in logs: {logs}");
        }
    }
}
