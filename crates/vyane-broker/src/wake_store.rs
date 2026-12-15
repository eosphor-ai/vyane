//! Opt-in, restart-safe file persistence for wake delivery state.
//!
//! Two small adapters keep wake delivery honest across a daemon restart:
//!
//! * [`FileDeadLetterStore`] keeps a bounded [`DeadLetterQueue`] on disk, so
//!   dead-lettered wakes are not lost and can be replayed after a restart.
//! * [`FileWakePolicyStore`] keeps the live idempotency and storm (cooldown)
//!   state of a [`WakePolicy`], so a restarted policy still refuses a wake it
//!   already allowed and still counts recent wakes against the storm window.
//!
//! A file starts with a legacy-compatible JSON checkpoint. Subsequent
//! changes are length-delimited, chained and checksummed. The final
//! incomplete frame of an interrupted append is never applied. A bounded
//! log is compacted by atomic checkpoint replacement. As with snapshots,
//! each path must have a single writer.
//!
//! * **Private.** The file is created owner-only through
//!   [`vyane_core::securefile`] and a load refuses a file that is not private
//!   to the current user.
//! * **No symlinks.** A symlink (or Windows junction) at the snapshot path is
//!   refused on load and on save, and the file is opened without following one.
//! * **Atomic.** An append syncs before delivery. A checkpoint uses a private
//!   file in the same directory, tightens its permissions, syncs it, renames
//!   it over the snapshot, and then performs a best-effort parent directory
//!   `fsync`. The atomic rename is the commit boundary: any failure before
//!   rename leaves the existing snapshot untouched and rolls back in-memory
//!   state; once rename succeeds, the new snapshot is committed on disk and a
//!   parent directory sync failure is logged without rolling back in-memory
//!   state. A crash leaves either the old or the new checkpoint.
//! * **Bounded and versioned.** The file size, record counts, and every text
//!   field are bounded, and the schema name and version must match exactly.
//! * **Fail-closed.** A malformed, oversized, wrong-version, non-private, or
//!   symlinked file is an error, never a silently empty state. Only a missing
//!   file loads as empty. Error text names the problem, never a stored value
//!   or the file path.
//! * **Sanitized.** Dead-letter error summaries pass through
//!   [`redact_error_summary`] on save and again on load, and envelopes are
//!   re-validated on load, so raw credentials or unsanitized summaries are
//!   neither written nor accepted.
//!
//! Neither adapter changes [`DeadLetterQueue`], [`WakePolicy`], or
//! [`RetryingWakeSink`](crate::RetryingWakeSink) behaviour. Callers opt in by
//! saving after a change and loading at start-up.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use vyane_core::text::sha256_hex;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use thiserror::Error;
use vyane_core::{
    OpenFlags, PRIVATE_FILE_MODE, PrivateProblem, SecureFileError, SecureTarget, fsync_directory,
    make_private_fd, open_nofollow, private_problem, replace, validate_identifier,
};

use crate::wake_envelope::{
    MAX_WAKE_TEXT_BYTES, ValidatedWakeEnvelope, WAKE_MESSAGE_KIND, WakeCategory, WakeEnvelope,
};
use crate::wake_policy::{
    MAX_DEDUP_CAPACITY, MAX_STORM_EVENTS, MAX_STORM_KEYS, WakeDedupEntry, WakePolicy,
    WakePolicyError, WakePolicyState, WakeStormEntry,
};
use crate::wake_retry::{
    DeadLetterQueue, DeadLetterQueueError, DeadLetterRecord, DeadLetterSummary, FailureClass,
    MAX_DEAD_LETTER_CAPACITY, MAX_ERROR_SUMMARY_BYTES, MAX_WAKE_RETRY_ATTEMPTS, NewDeadLetter,
    redact_error_summary,
};

/// Largest snapshot file either store reads or writes.
pub const MAX_WAKE_STORE_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Schema name of a dead-letter snapshot.
pub const DEAD_LETTER_STORE_SCHEMA: &str = "vyane.broker.dead_letters";
/// Schema version of a dead-letter snapshot.
pub const DEAD_LETTER_STORE_VERSION: u64 = 1;
/// Schema name of a wake policy snapshot.
pub const WAKE_POLICY_STORE_SCHEMA: &str = "vyane.broker.wake_policy";
/// Schema version of a wake policy snapshot.
pub const WAKE_POLICY_STORE_VERSION: u64 = 1;

/// Error code a restored record gets when its stored code is not one this
/// build knows. The stored code is still checked to be a short token.
pub const RESTORED_UNKNOWN_ERROR_CODE: &str = "wake_sink_unknown";

/// Sink error codes a restored record keeps verbatim.
const KNOWN_ERROR_CODES: [&str; 21] = [
    "wake_envelope_invalid",
    "wake_message_kind",
    "wake_not_allowed",
    "wake_payload_malformed",
    "wake_rate_limited",
    "wake_sink_bad_response",
    "wake_sink_deadline",
    "wake_sink_encode_failed",
    "wake_sink_key_invalid",
    "wake_sink_read_failed",
    "wake_sink_redirect",
    "wake_sink_rejected",
    "wake_sink_response_too_large",
    "wake_sink_server_error",
    "wake_sink_throttled",
    "wake_sink_timeout",
    "wake_sink_unavailable",
    "wake_sink_uncertain",
    "wake_sink_unreachable",
    "wake_sink_write_failed",
    "wake_storm_table_full",
];

const MAX_ERROR_CODE_BYTES: usize = 64;

/// A wake store could not load or save its snapshot.
///
/// Messages never include the snapshot path or a stored value.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WakeStoreError {
    /// An operating-system call failed.
    #[error("wake store {operation} failed: {source}")]
    Io {
        /// What the store was doing.
        operation: &'static str,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The snapshot path, or the path it would be written to, is a symlink
    /// or junction.
    #[error("wake store refuses a symlinked snapshot")]
    Symlink,
    /// The snapshot path is not a regular file.
    #[error("wake store snapshot is not a regular file")]
    NotAFile,
    /// The snapshot file is not private to the current user.
    #[error("wake store snapshot is not private ({0})")]
    NotPrivate(PrivateProblem),
    /// The snapshot is larger than [`MAX_WAKE_STORE_FILE_BYTES`].
    #[error("wake store snapshot exceeds {limit} bytes")]
    TooLarge {
        /// The byte limit.
        limit: u64,
    },
    /// The snapshot is not the expected schema or version.
    #[error("wake store snapshot has an unsupported schema or version")]
    Schema,
    /// The snapshot is not valid JSON or a field is missing, unknown, or out
    /// of range. The text names the field.
    #[error("wake store snapshot is malformed: {0}")]
    Malformed(&'static str),
    /// The requested dead-letter capacity is out of range.
    #[error(transparent)]
    Capacity(#[from] DeadLetterQueueError),
    /// The restored policy state was rejected.
    #[error("wake store policy state rejected: {0}")]
    Policy(#[from] WakePolicyError),
}

/// Result of syncing a delta or atomically replacing a checkpoint.
///
/// Strictly path-free and secret-free so callers can safely log or export it
/// in operational telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SnapshotCommitOutcome {
    /// A delta was synced or a checkpoint and its directory were synced.
    Committed,
    /// The atomic rename succeeded (so disk holds the new snapshot), but the
    /// subsequent best-effort parent directory `fsync` failed.
    CommittedWithoutDirSync {
        /// Coarse operating-system error category reported by the parent
        /// directory `fsync`, never containing a path or stored payload.
        error_kind: io::ErrorKind,
    },
}

impl SnapshotCommitOutcome {
    /// True for a synced append or a checkpoint whose directory sync succeeded.
    #[must_use]
    pub const fn is_dir_synced(self) -> bool {
        matches!(self, Self::Committed)
    }

    /// Coarse I/O error kind when the post-rename parent directory `fsync`
    /// failed, or `None` when no directory sync failed.
    #[must_use]
    pub const fn dir_sync_error_kind(self) -> Option<io::ErrorKind> {
        match self {
            Self::Committed => None,
            Self::CommittedWithoutDirSync { error_kind } => Some(error_kind),
        }
    }
}

/// Path-free, secret-free commit observability metrics for a wake store.
///
/// Tracks synced delta and checkpoint commits,
/// including how often the best-effort post-rename parent directory `fsync`
/// fell back. Pre-rename failures are not counted as commits.
///
/// Marked `non_exhaustive`. Crates outside `vyane-broker` can read the public
/// fields and build the zero value with [`Default`]. They cannot construct a
/// value with a struct literal, so adding a field later does not break them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WakeStoreMetrics {
    /// Total committed delta and checkpoint saves.
    pub commits_total: u64,
    /// Subset of committed saves where the post-rename parent directory
    /// `fsync` failed.
    pub post_rename_dir_sync_failures: u64,
    /// Outcome of the most recent committed save, or `None` before any save
    /// has committed on this store instance.
    pub last_commit_outcome: Option<SnapshotCommitOutcome>,
}

#[derive(Default)]
struct MetricsTracker {
    state: Mutex<WakeStoreMetrics>,
}

impl MetricsTracker {
    fn record(&self, outcome: SnapshotCommitOutcome) {
        let mut metrics = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        metrics.commits_total = metrics.commits_total.saturating_add(1);
        if matches!(
            outcome,
            SnapshotCommitOutcome::CommittedWithoutDirSync { .. }
        ) {
            metrics.post_rename_dir_sync_failures =
                metrics.post_rename_dir_sync_failures.saturating_add(1);
        }
        metrics.last_commit_outcome = Some(outcome);
    }

    fn snapshot(&self) -> WakeStoreMetrics {
        *self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Clone for MetricsTracker {
    /// Copy the counters observed right now into a new mutex.
    ///
    /// The clone does not share `self`'s mutex, and the counters are not an
    /// `Arc<AtomicU64>`. Later `record` calls on either tracker stay local.
    fn clone(&self) -> Self {
        Self {
            state: Mutex::new(self.snapshot()),
        }
    }
}

impl fmt::Debug for MetricsTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.snapshot().fmt(f)
    }
}

/// Crash-safe file persistence for a bounded [`DeadLetterQueue`].
///
/// The store owns the in-memory queue. A push logs one sanitized record
/// and its eviction policy. Acknowledgements log removed IDs. The store
/// syncs each change or a compacted checkpoint before returning.
///
/// Replay is two steps so a crash mid-replay never loses a record:
/// [`Self::take_for_replay`] returns copies and leaves the records in place,
/// and [`Self::remove_by_event_id`] (or [`Self::remove`]) drops them and
/// saves once the replay succeeded.
#[derive(Debug)]
pub struct FileDeadLetterStore {
    path: PathBuf,
    queue: DeadLetterQueue,
    position: Mutex<LogPosition>,
    metrics: MetricsTracker,
}

impl FileDeadLetterStore {
    /// Load the snapshot at `path`, or start empty when it does not exist.
    ///
    /// `capacity` bounds the in-memory queue as in [`DeadLetterQueue::new`].
    /// When the snapshot holds more records than `capacity`, the oldest are
    /// dropped and counted as evicted. Any other problem with an existing
    /// file is an error.
    pub fn load(path: impl Into<PathBuf>, capacity: usize) -> Result<Self, WakeStoreError> {
        let path = path.into();
        // Validate capacity before touching the file.
        DeadLetterQueue::new(capacity)?;
        let (queue, position) = match read_private_snapshot(&path)? {
            None => (DeadLetterQueue::new(capacity)?, LogPosition::default()),
            Some(bytes) => {
                // Replay the original evictions before applying a new capacity.
                let (restored, mut position) = replay_log(
                    &bytes,
                    |base| decode_dead_letters(base, MAX_DEAD_LETTER_CAPACITY),
                    apply_queue_change,
                )?;
                if restored.len() > capacity {
                    position = LogPosition::default();
                }
                (
                    DeadLetterQueue::restore(
                        capacity,
                        restored.next_id(),
                        restored.evicted_count(),
                        restored.list(),
                    )?,
                    position,
                )
            }
        };
        Ok(Self {
            path,
            queue,
            position: Mutex::new(position),
            metrics: MetricsTracker::default(),
        })
    }

    /// Snapshot path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path-free commit metrics recorded by this store instance.
    #[must_use]
    pub fn metrics(&self) -> WakeStoreMetrics {
        self.metrics.snapshot()
    }

    /// The in-memory queue. Mutate it only through this store.
    #[must_use]
    pub const fn queue(&self) -> &DeadLetterQueue {
        &self.queue
    }

    /// Path-free, secret-free summary of the records this store still retains.
    ///
    /// This is [`DeadLetterQueue::summary`] on the in-memory queue. The
    /// snapshot path, envelopes, and error text are not part of the result.
    /// Calling it does not read or write the snapshot file.
    #[must_use]
    pub fn summary(&self) -> DeadLetterSummary {
        self.queue.summary()
    }

    /// Records from oldest to newest.
    #[must_use]
    pub fn list(&self) -> Vec<DeadLetterRecord> {
        self.queue.list()
    }

    /// Number of stored records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// True when no record is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Write the current queue to disk atomically.
    ///
    /// Any failure before the atomic rename leaves the existing snapshot
    /// untouched and returns an error. Once the rename commits the new
    /// snapshot on disk, parent directory `fsync` is best-effort.
    pub fn save(&self) -> Result<(), WakeStoreError> {
        self.save_with_outcome().map(|_| ())
    }

    /// Write the current queue to disk atomically and return its
    /// [`SnapshotCommitOutcome`].
    ///
    /// Follows the same commit boundary as [`Self::save`] and updates
    /// [`Self::metrics`] only after the append or checkpoint commits.
    pub fn save_with_outcome(&self) -> Result<SnapshotCommitOutcome, WakeStoreError> {
        self.save_with(write_private_snapshot)
    }

    fn save_with<F>(&self, write_snapshot: F) -> Result<SnapshotCommitOutcome, WakeStoreError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    {
        let bytes = encode_dead_letters(&self.queue)?;
        let outcome = write_snapshot(&self.path, &bytes)?;
        *self
            .position
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = LogPosition::checkpoint(&bytes);
        self.metrics.record(outcome);
        Ok(outcome)
    }

    /// Enqueue `item` (redacting its error summary, evicting the oldest
    /// record when full) and save.
    ///
    /// Restore the queue on a failed append or checkpoint. A directory sync
    /// warning after checkpoint publication does not undo the commit.
    pub fn push_and_save(
        &mut self,
        item: NewDeadLetter,
    ) -> Result<DeadLetterRecord, WakeStoreError> {
        self.push_and_save_with_outcome(item)
            .map(|(record, _)| record)
    }

    /// Enqueue `item`, save atomically, and return both the persisted record
    /// and its [`SnapshotCommitOutcome`].
    ///
    /// Follows the same commit boundary and rollback guarantees as
    /// [`Self::push_and_save`].
    pub fn push_and_save_with_outcome(
        &mut self,
        item: NewDeadLetter,
    ) -> Result<(DeadLetterRecord, SnapshotCommitOutcome), WakeStoreError> {
        self.push_with(item, |store, record| {
            let delta =
                json!({"push":encode_dead_letter(record),"capacity":store.queue.capacity()});
            store.commit_change(Some(delta))
        })
    }

    fn commit_change(
        &self,
        change: Option<Value>,
    ) -> Result<SnapshotCommitOutcome, WakeStoreError> {
        let outcome = self
            .position
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .persist(&self.path, change, || encode_dead_letters(&self.queue))?;
        self.metrics.record(outcome);
        Ok(outcome)
    }

    #[cfg(test)]
    fn push_and_save_with<F>(
        &mut self,
        item: NewDeadLetter,
        write_snapshot: F,
    ) -> Result<(DeadLetterRecord, SnapshotCommitOutcome), WakeStoreError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    {
        self.push_with(item, |store, _| store.save_with(write_snapshot))
    }

    fn push_with(
        &mut self,
        item: NewDeadLetter,
        commit: impl FnOnce(&Self, &DeadLetterRecord) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    ) -> Result<(DeadLetterRecord, SnapshotCommitOutcome), WakeStoreError> {
        if self.queue.next_id() == u64::MAX {
            return Err(WakeStoreError::Malformed("exhausted dead-letter ids"));
        }
        let before = self.snapshot_queue();
        let record = self.queue.push(item);
        match commit(self, &record) {
            Ok(outcome) => Ok((record, outcome)),
            Err(error) => {
                self.queue = before;
                Err(error)
            }
        }
    }

    /// Copies of the records for `event_id`, oldest first, for replay.
    ///
    /// Nothing is removed. Call [`Self::remove_by_event_id`] after the
    /// replay succeeded.
    #[must_use]
    pub fn take_for_replay(&self, event_id: &str) -> Vec<DeadLetterRecord> {
        self.queue
            .list()
            .into_iter()
            .filter(|record| record.envelope.event_id == event_id)
            .collect()
    }

    /// Remove every record for `event_id` and save. Returns the removed
    /// records, oldest first. Nothing is written when none matched.
    ///
    /// A failed append or checkpoint keeps the records in memory. A
    /// directory sync warning after publication does not undo a checkpoint.
    pub fn remove_by_event_id(
        &mut self,
        event_id: &str,
    ) -> Result<Vec<DeadLetterRecord>, WakeStoreError> {
        self.remove_by_event_id_with_outcome(event_id)
            .map(|(removed, _)| removed)
    }

    /// Remove every record for `event_id`, save atomically, and return the
    /// removed records along with the [`SnapshotCommitOutcome`].
    ///
    /// Returns `None` for the outcome when no records matched and nothing was
    /// written to disk. Follows the same commit boundary and rollback
    /// guarantees as [`Self::remove_by_event_id`].
    pub fn remove_by_event_id_with_outcome(
        &mut self,
        event_id: &str,
    ) -> Result<(Vec<DeadLetterRecord>, Option<SnapshotCommitOutcome>), WakeStoreError> {
        let ids: Vec<_> = self
            .take_for_replay(event_id)
            .iter()
            .map(|record| record.id)
            .collect();
        self.remove_ids_with(&ids, Self::commit_removal)
    }

    fn commit_removal(
        &self,
        removed: &[DeadLetterRecord],
    ) -> Result<SnapshotCommitOutcome, WakeStoreError> {
        // Compact immediately when half the queue has been acknowledged.
        let change = (removed.len() < self.len()).then(|| {
            json!({
                "remove":removed.iter().map(|r|r.id).collect::<Vec<_>>()
            })
        });
        self.commit_change(change)
    }

    #[cfg(test)]
    fn remove_by_event_id_with<F>(
        &mut self,
        event_id: &str,
        write_snapshot: F,
    ) -> Result<(Vec<DeadLetterRecord>, Option<SnapshotCommitOutcome>), WakeStoreError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    {
        let ids: Vec<u64> = self
            .take_for_replay(event_id)
            .iter()
            .map(|record| record.id)
            .collect();
        self.remove_ids_with(&ids, |store, _| store.save_with(write_snapshot))
    }

    /// Remove the record with `id` and save. Nothing is written when it is
    /// not present.
    ///
    /// Follows the same commit boundary as [`Self::remove_by_event_id`].
    pub fn remove(&mut self, id: u64) -> Result<Option<DeadLetterRecord>, WakeStoreError> {
        self.remove_with_outcome(id)
            .map(|removed| removed.map(|(record, _)| record))
    }

    /// Remove the record with `id`, save atomically, and return both the
    /// removed record and its [`SnapshotCommitOutcome`].
    ///
    /// Returns `Ok(None)` without writing to disk when `id` is not present.
    /// Follows the same commit boundary as [`Self::remove`].
    pub fn remove_with_outcome(
        &mut self,
        id: u64,
    ) -> Result<Option<(DeadLetterRecord, SnapshotCommitOutcome)>, WakeStoreError> {
        let (removed, outcome) = self.remove_ids_with(&[id], Self::commit_removal)?;
        Ok(removed.into_iter().next().zip(outcome))
    }

    #[cfg(test)]
    fn remove_with<F>(
        &mut self,
        id: u64,
        write_snapshot: F,
    ) -> Result<Option<(DeadLetterRecord, SnapshotCommitOutcome)>, WakeStoreError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    {
        let (removed, outcome) =
            self.remove_ids_with(&[id], |store, _| store.save_with(write_snapshot))?;
        Ok(removed.into_iter().next().zip(outcome))
    }

    fn remove_ids_with(
        &mut self,
        ids: &[u64],
        commit: impl FnOnce(&Self, &[DeadLetterRecord]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    ) -> Result<(Vec<DeadLetterRecord>, Option<SnapshotCommitOutcome>), WakeStoreError> {
        if ids.is_empty() {
            return Ok((Vec::new(), None));
        }
        let before = self.snapshot_queue();
        let removed: Vec<_> = ids.iter().filter_map(|id| self.queue.remove(*id)).collect();
        if removed.is_empty() {
            return Ok((removed, None));
        }
        match commit(self, &removed) {
            Ok(outcome) => Ok((removed, Some(outcome))),
            Err(error) => {
                self.queue = before;
                Err(error)
            }
        }
    }

    fn snapshot_queue(&self) -> DeadLetterQueue {
        DeadLetterQueue::restore(
            self.queue.capacity(),
            self.queue.next_id(),
            self.queue.evicted_count(),
            self.queue.list(),
        )
        .unwrap_or_default()
    }
}

/// Crash-safe file persistence for [`WakePolicy`] dedup and storm state.
///
/// The allowlist and limits stay configuration. At start-up, build the
/// policy from configuration, then call [`Self::load_into`]. After each
/// allowed wake (or on a timer), call [`Self::save`].
///
/// Each admission records a FIFO change and the affected storm windows.
/// Expired entries are pruned on replay and disappear from the file when
/// the next checkpoint replaces the bounded log.
///
/// # Cloning
///
/// [`Clone`] copies the snapshot path and the commit metrics as they stand
/// at that moment. The copy stores those counters in its own mutex. It does
/// not share them with the original, and they are not an `Arc<AtomicU64>`.
/// A later save on either store updates only that store's metrics. The
/// append position and previous state are shared, serializing commits
/// from clones to the same path.
#[derive(Debug, Clone)]
pub struct FileWakePolicyStore {
    path: PathBuf,
    log: Arc<Mutex<PolicyLog>>,
    metrics: MetricsTracker,
}

impl FileWakePolicyStore {
    /// A store for the snapshot at `path`. Nothing is read yet.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            log: Arc::default(),
            metrics: MetricsTracker::default(),
        }
    }

    /// Snapshot path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path-free commit metrics recorded by this store instance.
    ///
    /// A [`Clone`] of the store copies this snapshot. Saves on the clone do
    /// not change the counters returned here, and saves on this store do not
    /// change the clone. See [`FileWakePolicyStore`].
    #[must_use]
    pub fn metrics(&self) -> WakeStoreMetrics {
        self.metrics.snapshot()
    }

    /// Read and validate the snapshot. `None` when the file does not exist.
    pub fn load_state(&self) -> Result<Option<WakePolicyState>, WakeStoreError> {
        let mut log = self
            .log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(bytes) = read_private_snapshot(&self.path)? else {
            *log = PolicyLog::default();
            return Ok(None);
        };
        let (state, position) = replay_log(&bytes, decode_policy_state, apply_policy_change)?;
        *log = PolicyLog {
            position,
            state: state.clone(),
        };
        Ok(Some(state))
    }

    /// Restore `policy` from the snapshot as of `now`. Returns `false` and
    /// leaves the policy unchanged when there is no snapshot.
    ///
    /// On error the policy is unchanged.
    pub fn load_into(
        &self,
        policy: &mut WakePolicy,
        now: DateTime<Utc>,
    ) -> Result<bool, WakeStoreError> {
        let Some(state) = self.load_state()? else {
            return Ok(false);
        };
        policy.restore_state(state, now)?;
        Ok(true)
    }

    /// Write the live state of `policy` to disk atomically.
    ///
    /// Append one admission or replace the checkpoint for a bulk change.
    /// A save error prevents delivery. Once published, a checkpoint remains
    /// committed even when syncing the parent directory reports a warning.
    pub fn save(&self, policy: &WakePolicy) -> Result<(), WakeStoreError> {
        self.save_with_outcome(policy).map(|_| ())
    }

    /// Write the live state of `policy` to disk atomically and return its
    /// [`SnapshotCommitOutcome`].
    ///
    /// Follows the same commit boundary as [`Self::save`] and updates
    /// [`Self::metrics`] only after the append or checkpoint commits.
    pub fn save_with_outcome(
        &self,
        policy: &WakePolicy,
    ) -> Result<SnapshotCommitOutcome, WakeStoreError> {
        let state = policy.export_state();
        let mut log = self
            .log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let change = policy_change(&log.state, &state);
        let outcome = log
            .position
            .persist(&self.path, change, || encode_policy_state(&state))?;
        log.state = state;
        self.metrics.record(outcome);
        Ok(outcome)
    }

    #[cfg(test)]
    fn save_with<F>(
        &self,
        policy: &WakePolicy,
        write_snapshot: F,
    ) -> Result<SnapshotCommitOutcome, WakeStoreError>
    where
        F: FnOnce(&Path, &[u8]) -> Result<SnapshotCommitOutcome, WakeStoreError>,
    {
        let state = policy.export_state();
        let bytes = encode_policy_state(&state)?;
        let outcome = write_snapshot(&self.path, &bytes)?;
        *self
            .log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PolicyLog {
            position: LogPosition::checkpoint(&bytes),
            state,
        };
        self.metrics.record(outcome);
        Ok(outcome)
    }
}

// ---------------------------------------------------------------------------
// Policy deltas
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PolicyLog {
    position: LogPosition,
    state: WakePolicyState,
}

impl fmt::Debug for PolicyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyLog")
            .field("bytes", &self.position.len)
            .finish_non_exhaustive()
    }
}

fn window_key(entry: &WakeStormEntry) -> (&str, &str) {
    (&entry.target, entry.category.as_str())
}

// One admission retains a suffix of the previous FIFO, appends one key,
// and advances just one storm window. Other windows may expire. Arbitrary
// state replacement (including a delivery rollback) takes a checkpoint.
fn policy_change(old: &WakePolicyState, new: &WakePolicyState) -> Option<Value> {
    let (added, kept) = new.dedup.split_last()?;
    let high = new.high_water?;
    if !old
        .storm
        .windows(2)
        .all(|w| window_key(&w[0]) < window_key(&w[1]))
        || !old.dedup.ends_with(kept)
        || added.recorded_at != high
        || old.high_water.is_some_and(|t| t > high)
    {
        return None;
    }
    let mut changes = Vec::new();
    let mut previous = old.storm.iter().peekable();
    for window in &new.storm {
        let key = window_key(window);
        while previous.peek().is_some_and(|w| window_key(w) < key) {
            let (target, category) = window_key(previous.next()?);
            changes.push(json!({"target":target,"category":category,"keep":0,"add":false}));
        }
        let stamps = if previous.peek().is_some_and(|w| window_key(w) == key) {
            previous.next()?.admitted_at.as_slice()
        } else {
            &[]
        };
        if stamps == window.admitted_at {
            continue;
        }
        let (keep, add) = if stamps.ends_with(&window.admitted_at) {
            (window.admitted_at.len(), false)
        } else {
            let (last, rest) = window.admitted_at.split_last()?;
            if *last != high || !stamps.ends_with(rest) {
                return None;
            }
            (rest.len(), true)
        };
        changes.push(json!({"target":key.0,"category":key.1,"keep":keep,"add":add}));
    }
    for w in previous {
        changes
            .push(json!({"target":w.target,"category":w.category.as_str(),"keep":0,"add":false}));
    }
    // A full table can expire a key and add a lexically earlier one in the
    // same admission. Replay removals first to respect the capacity limit.
    changes.sort_by_key(|change| change["add"] == true);
    Some(json!({
        "keep": kept.len(),
        "sender": added.sender,
        "idempotency_key": added.idempotency_key,
        "high_water": timestamp_text(high),
        "windows": changes,
    }))
}

fn apply_policy_change(state: &mut WakePolicyState, change: &Object) -> Result<(), WakeStoreError> {
    only_keys(
        change,
        &["keep", "sender", "idempotency_key", "high_water", "windows"],
        "policy change",
    )?;
    let high = timestamp(change, "high_water")?;
    let keep = unsigned(change, "keep")?;
    if keep > state.dedup.len() as u64
        || keep >= MAX_DEDUP_CAPACITY as u64
        || state.high_water.is_some_and(|t| t > high)
    {
        return Err(WakeStoreError::Malformed("dedup"));
    }
    state.dedup.drain(..state.dedup.len() - keep as usize);
    state.dedup.push(WakeDedupEntry {
        sender: identifier(change, "sender")?,
        idempotency_key: identifier(change, "idempotency_key")?,
        recorded_at: high,
    });
    state.high_water = Some(high);
    for item in array(change, "windows")? {
        let item = object(item, "window")?;
        only_keys(item, &["target", "category", "keep", "add"], "window")?;
        let target = identifier(item, "target")?;
        let category = WakeCategory::parse(text(item, "category")?)
            .map_err(|_| WakeStoreError::Malformed("category"))?;
        let keep = unsigned(item, "keep")?;
        let add = field(item, "add")?
            .as_bool()
            .ok_or(WakeStoreError::Malformed("add"))?;
        let key = (target.as_str(), category.as_str());
        let index = match state.storm.binary_search_by(|w| window_key(w).cmp(&key)) {
            Ok(index) => index,
            Err(index) if add && state.storm.len() < MAX_STORM_KEYS => {
                state.storm.insert(
                    index,
                    WakeStormEntry {
                        target,
                        category,
                        admitted_at: Vec::new(),
                    },
                );
                index
            }
            _ => return Err(WakeStoreError::Malformed("window")),
        };
        let stamps = &mut state.storm[index].admitted_at;
        if keep > stamps.len() as u64 || keep + u64::from(add) > MAX_STORM_EVENTS as u64 {
            return Err(WakeStoreError::Malformed("admitted_at"));
        }
        stamps.drain(..stamps.len() - keep as usize);
        if add {
            stamps.push(high);
        }
        if stamps.is_empty() {
            state.storm.remove(index);
        }
    }
    Ok(())
}

// Incremental file format
// ---------------------------------------------------------------------------

// An ASCII record separator cannot occur literally inside valid JSON. This
// leaves existing, possibly pretty-printed checkpoints readable verbatim.
const FRAME: u8 = 0x1e;
const MIN_LOG_BYTES: u64 = 64 * 1024;
const FRAME_HEADER: usize = 1 + 8 + 64;

#[derive(Debug, Default)]
struct LogPosition {
    len: u64,
    base: u64,
    digest: String,
    torn: bool,
}

impl LogPosition {
    fn checkpoint(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            base: bytes.len() as u64,
            digest: sha256_hex(bytes),
            torn: false,
        }
    }

    fn frame(&self, change: Value) -> Result<(Vec<u8>, String), WakeStoreError> {
        let payload = serde_json::to_vec(&json!({"previous":self.digest,"change":change}))
            .map_err(|_| WakeStoreError::Malformed("encode"))?;
        let digest = sha256_hex(&payload);
        let mut frame = format!("\x1e{:08x}{digest}", payload.len()).into_bytes();
        frame.extend_from_slice(&payload);
        frame.push(b'\n');
        Ok((frame, digest))
    }

    fn persist(
        &mut self,
        path: &Path,
        delta: Option<Value>,
        encode: impl FnOnce() -> Result<Vec<u8>, WakeStoreError>,
    ) -> Result<SnapshotCommitOutcome, WakeStoreError> {
        // Grow the budget with the live set, so checkpoints amortize over
        // proportional changes instead of rewriting a large set every N calls.
        if self.base > 0
            && !self.torn
            && self.len - self.base < self.base.max(MIN_LOG_BYTES)
            && let Some(delta) = delta
        {
            let (frame, digest) = self.frame(delta)?;
            if self.len + frame.len() as u64 <= MAX_WAKE_STORE_FILE_BYTES {
                append_frame(path, self.len, &frame)?;
                self.len += frame.len() as u64;
                self.digest = digest;
                return Ok(SnapshotCommitOutcome::Committed);
            }
        }
        let bytes = encode()?;
        let outcome = write_private_snapshot(path, &bytes)?;
        *self = Self::checkpoint(&bytes);
        Ok(outcome)
    }
}

fn append_frame(path: &Path, expected: u64, frame: &[u8]) -> Result<(), WakeStoreError> {
    if !check_not_link(path)? {
        return Err(WakeStoreError::Malformed("missing checkpoint"));
    }
    let mut file = open_nofollow(path, OpenFlags::RDWR, 0).map_err(secure_error("open"))?;
    if !file.metadata().map_err(io_error("stat"))?.is_file() {
        return Err(WakeStoreError::NotAFile);
    }
    if let Some(problem) =
        private_problem(SecureTarget::File(&file), None, false).map_err(secure_error("check"))?
    {
        return Err(WakeStoreError::NotPrivate(problem));
    }
    if file.seek(SeekFrom::End(0)).map_err(io_error("seek"))? != expected {
        return Err(WakeStoreError::Malformed("stale checkpoint"));
    }
    if let Err(e) = file.write_all(frame).and_then(|_| file.sync_all()) {
        file.set_len(expected)
            .and_then(|_| file.sync_all())
            .map_err(io_error("rollback"))?;
        return Err(io_error("append")(e));
    }
    Ok(())
}

fn replay_log<T>(
    bytes: &[u8],
    decode: impl FnOnce(&[u8]) -> Result<T, WakeStoreError>,
    apply: impl Fn(&mut T, &Object) -> Result<(), WakeStoreError>,
) -> Result<(T, LogPosition), WakeStoreError> {
    let split = bytes
        .iter()
        .position(|b| *b == FRAME)
        .unwrap_or(bytes.len());
    let (base, mut log) = bytes.split_at(split);
    let mut state = decode(base)?;
    let mut pos = LogPosition::checkpoint(base);
    let invalid = || WakeStoreError::Malformed("log frame");
    while !log.is_empty() {
        if log[0] != FRAME
            || !log[1..log.len().min(FRAME_HEADER)]
                .iter()
                .all(u8::is_ascii_hexdigit)
        {
            return Err(invalid());
        }
        if log.len() < FRAME_HEADER {
            pos.torn = true;
            break;
        }
        let size =
            usize::from_str_radix(std::str::from_utf8(&log[1..9]).map_err(|_| invalid())?, 16)
                .map_err(|_| invalid())?;
        if size == 0 || size as u64 > MAX_WAKE_STORE_FILE_BYTES {
            return Err(invalid());
        }
        let end = FRAME_HEADER + size;
        if log.len() <= end {
            if log[FRAME_HEADER..]
                .iter()
                .any(|b| matches!(*b, FRAME | b'\n'))
            {
                return Err(invalid());
            }
            pos.torn = true;
            break;
        }
        let payload = &log[FRAME_HEADER..end];
        let digest = sha256_hex(payload);
        if log[end] != b'\n' || digest.as_bytes() != &log[9..FRAME_HEADER] {
            return Err(invalid());
        }
        let wrapper: Object = serde_json::from_slice(payload).map_err(|_| invalid())?;
        only_keys(&wrapper, &["previous", "change"], "log")?;
        if text(&wrapper, "previous")? != pos.digest {
            return Err(invalid());
        }
        apply(&mut state, object(field(&wrapper, "change")?, "change")?)?;
        pos.digest = digest;
        pos.len += (end + 1) as u64;
        log = &log[end + 1..];
    }
    Ok((state, pos))
}

// File I/O
// ---------------------------------------------------------------------------

fn io_error(operation: &'static str) -> impl FnOnce(io::Error) -> WakeStoreError {
    move |source| WakeStoreError::Io { operation, source }
}

fn secure_error(operation: &'static str) -> impl FnOnce(SecureFileError) -> WakeStoreError {
    move |error| {
        if is_link_refusal(&error) {
            return WakeStoreError::Symlink;
        }
        match error {
            SecureFileError::Io { source, .. } => WakeStoreError::Io { operation, source },
            other => WakeStoreError::Io {
                operation,
                source: io::Error::other(other.to_string()),
            },
        }
    }
}

fn is_link_refusal(error: &SecureFileError) -> bool {
    let SecureFileError::Io { message, source } = error else {
        return false;
    };
    let text = format!("{message} {source}").to_ascii_lowercase();
    text.contains("symbolic link") || text.contains("too many levels") || text.contains("junction")
}

/// Refuse a symlink at `path`. `Ok(false)` when nothing is there.
fn check_not_link(path: &Path) -> Result<bool, WakeStoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || is_reparse_link(&meta) => {
            Err(WakeStoreError::Symlink)
        }
        Ok(meta) if !meta.is_file() => Err(WakeStoreError::NotAFile),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error("stat")(error)),
    }
}

#[cfg(windows)]
fn is_reparse_link(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_link(_meta: &std::fs::Metadata) -> bool {
    false
}

fn read_private_snapshot(path: &Path) -> Result<Option<Vec<u8>>, WakeStoreError> {
    if !check_not_link(path)? {
        return Ok(None);
    }
    let file = match open_nofollow(path, OpenFlags::RDONLY, 0) {
        Ok(file) => file,
        Err(error) if error.io_kind() == Some(io::ErrorKind::NotFound) => return Ok(None),
        Err(error) => return Err(secure_error("open")(error)),
    };
    let meta = file.metadata().map_err(io_error("stat"))?;
    if !meta.is_file() {
        return Err(WakeStoreError::NotAFile);
    }
    if let Some(problem) =
        private_problem(SecureTarget::File(&file), None, false).map_err(secure_error("check"))?
    {
        return Err(WakeStoreError::NotPrivate(problem));
    }
    if meta.len() > MAX_WAKE_STORE_FILE_BYTES {
        return Err(WakeStoreError::TooLarge {
            limit: MAX_WAKE_STORE_FILE_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_WAKE_STORE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error("read"))?;
    if bytes.len() as u64 > MAX_WAKE_STORE_FILE_BYTES {
        return Err(WakeStoreError::TooLarge {
            limit: MAX_WAKE_STORE_FILE_BYTES,
        });
    }
    Ok(Some(bytes))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn replace_snapshot(src: &Path, dst: &Path) -> Result<(), SecureFileError> {
    replace(src, dst)
}

fn sync_parent_dir(parent: &Path) -> Result<(), SecureFileError> {
    fsync_directory(parent)
}

fn write_private_snapshot(
    path: &Path,
    bytes: &[u8],
) -> Result<SnapshotCommitOutcome, WakeStoreError> {
    write_private_snapshot_with(
        path,
        bytes,
        write_and_sync,
        replace_snapshot,
        sync_parent_dir,
    )
}

fn write_private_snapshot_with<W, R, S>(
    path: &Path,
    bytes: &[u8],
    write_temp: W,
    rename_temp: R,
    sync_parent: S,
) -> Result<SnapshotCommitOutcome, WakeStoreError>
where
    W: FnOnce(File, &[u8]) -> Result<(), WakeStoreError>,
    R: FnOnce(&Path, &Path) -> Result<(), SecureFileError>,
    S: FnOnce(&Path) -> Result<(), SecureFileError>,
{
    if bytes.len() as u64 > MAX_WAKE_STORE_FILE_BYTES {
        return Err(WakeStoreError::TooLarge {
            limit: MAX_WAKE_STORE_FILE_BYTES,
        });
    }
    check_not_link(path)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(WakeStoreError::Malformed("path"))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(
        ".{name}.tmp-{}-{nanos:x}-{counter}",
        std::process::id()
    ));

    let file = open_nofollow(
        &temp,
        OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL,
        PRIVATE_FILE_MODE,
    )
    .map_err(secure_error("create"))?;
    // Pre-commit phase: any failure before `rename_temp` leaves the target
    // snapshot untouched so callers may safely roll back in-memory state.
    let committed = write_temp(file, bytes)
        .and_then(|()| rename_temp(&temp, path).map_err(secure_error("rename")));
    if let Err(error) = committed {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }

    // Commit boundary crossed: `rename_temp` has already replaced `path` with
    // the file-synced private snapshot. Treat parent directory `fsync` as
    // best-effort so callers never falsely roll back in-memory state after
    // disk already committed.
    match sync_parent(&parent) {
        Ok(()) => Ok(SnapshotCommitOutcome::Committed),
        Err(error) => {
            let error_kind = error.io_kind().unwrap_or(io::ErrorKind::Other);
            log_post_rename_dir_sync_failure(error_kind);
            Ok(SnapshotCommitOutcome::CommittedWithoutDirSync { error_kind })
        }
    }
}

fn log_post_rename_dir_sync_failure(error_kind: io::ErrorKind) {
    // Log only the coarse I/O error kind, never the path or stored contents.
    tracing::warn!(
        operation = "sync_directory",
        ?error_kind,
        "wake store snapshot committed by atomic rename, but parent directory fsync failed"
    );
}

fn write_and_sync(mut file: File, bytes: &[u8]) -> Result<(), WakeStoreError> {
    make_private_fd(&file, PRIVATE_FILE_MODE).map_err(secure_error("protect"))?;
    file.write_all(bytes).map_err(io_error("write"))?;
    file.sync_all().map_err(io_error("sync"))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

type Object = Map<String, Value>;

fn parse_root(bytes: &[u8], schema: &str, version: u64) -> Result<Object, WakeStoreError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| WakeStoreError::Malformed("json"))?;
    let Value::Object(root) = value else {
        return Err(WakeStoreError::Malformed("root"));
    };
    if root.get("schema").and_then(Value::as_str) != Some(schema)
        || root.get("version").and_then(Value::as_u64) != Some(version)
    {
        return Err(WakeStoreError::Schema);
    }
    Ok(root)
}

/// Reject keys outside `allowed`.
fn only_keys(object: &Object, allowed: &[&str], what: &'static str) -> Result<(), WakeStoreError> {
    if object.keys().all(|key| allowed.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(WakeStoreError::Malformed(what))
    }
}

fn object<'a>(value: &'a Value, what: &'static str) -> Result<&'a Object, WakeStoreError> {
    value.as_object().ok_or(WakeStoreError::Malformed(what))
}

fn field<'a>(object: &'a Object, key: &'static str) -> Result<&'a Value, WakeStoreError> {
    object.get(key).ok_or(WakeStoreError::Malformed(key))
}

fn text<'a>(object: &'a Object, key: &'static str) -> Result<&'a str, WakeStoreError> {
    field(object, key)?
        .as_str()
        .ok_or(WakeStoreError::Malformed(key))
}

fn identifier(object: &Object, key: &'static str) -> Result<String, WakeStoreError> {
    let value = text(object, key)?;
    validate_identifier(key, value, MAX_WAKE_TEXT_BYTES)
        .map_err(|_| WakeStoreError::Malformed(key))?;
    Ok(value.to_string())
}

fn unsigned(object: &Object, key: &'static str) -> Result<u64, WakeStoreError> {
    field(object, key)?
        .as_u64()
        .ok_or(WakeStoreError::Malformed(key))
}

fn array<'a>(object: &'a Object, key: &'static str) -> Result<&'a Vec<Value>, WakeStoreError> {
    field(object, key)?
        .as_array()
        .ok_or(WakeStoreError::Malformed(key))
}

fn timestamp_text(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_timestamp(value: &Value, what: &'static str) -> Result<DateTime<Utc>, WakeStoreError> {
    let raw = value.as_str().ok_or(WakeStoreError::Malformed(what))?;
    if raw.len() > 64 {
        return Err(WakeStoreError::Malformed(what));
    }
    DateTime::parse_from_rfc3339(raw)
        .map(|at| at.with_timezone(&Utc))
        .map_err(|_| WakeStoreError::Malformed(what))
}

fn timestamp(object: &Object, key: &'static str) -> Result<DateTime<Utc>, WakeStoreError> {
    parse_timestamp(field(object, key)?, key)
}

fn to_bytes(value: &Value) -> Result<Vec<u8>, WakeStoreError> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| WakeStoreError::Malformed("encode"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Dead-letter codec
// ---------------------------------------------------------------------------

const DEAD_LETTER_ROOT_KEYS: [&str; 5] =
    ["schema", "version", "next_id", "evicted_count", "records"];
const DEAD_LETTER_RECORD_KEYS: [&str; 10] = [
    "id",
    "sender",
    "target",
    "transport_idempotency_key",
    "envelope",
    "attempts",
    "failure_class",
    "last_error_code",
    "last_error_summary",
    "dead_lettered_at",
];
const ENVELOPE_KEYS: [&str; 8] = [
    "idempotency_key",
    "message_kind",
    "event_id",
    "event_type",
    "source_label",
    "occurred_at",
    "category",
    "summary",
];

fn encode_dead_letter(record: &DeadLetterRecord) -> Value {
    let envelope = &record.envelope;
    json!({
        "id": record.id,
        "sender": record.sender,
        "target": record.target,
        "transport_idempotency_key": record.transport_idempotency_key,
        "envelope": {
            "idempotency_key": envelope.idempotency_key,
            "message_kind": WAKE_MESSAGE_KIND,
            "event_id": envelope.event_id,
            "event_type": envelope.event_type,
            "source_label": envelope.source_label,
            "occurred_at": timestamp_text(envelope.occurred_at),
            "category": envelope.category.as_str(),
            "summary": envelope.summary,
        },
        "attempts": record.attempts,
        "failure_class": record.failure_class.as_str(),
        "last_error_code": record.last_error_code,
        // Records only enter the queue redacted; redact again so a
        // snapshot can never carry a raw credential.
        "last_error_summary": redact_error_summary(&record.last_error_summary),
        "dead_lettered_at": timestamp_text(record.dead_lettered_at),
    })
}
fn encode_dead_letters(queue: &DeadLetterQueue) -> Result<Vec<u8>, WakeStoreError> {
    let records: Vec<Value> = queue.list().iter().map(encode_dead_letter).collect();

    to_bytes(&json!({
        "schema": DEAD_LETTER_STORE_SCHEMA,
        "version": DEAD_LETTER_STORE_VERSION,
        "next_id": queue.next_id(),
        "evicted_count": queue.evicted_count(),
        "records": records,
    }))
}

fn apply_queue_change(queue: &mut DeadLetterQueue, change: &Object) -> Result<(), WakeStoreError> {
    if let Some(raw) = change.get("push") {
        only_keys(change, &["push", "capacity"], "push")?;
        let record = decode_dead_letter(raw)?;
        let capacity = unsigned(change, "capacity")?;
        if capacity == 0
            || capacity > MAX_DEAD_LETTER_CAPACITY as u64
            || record.id != queue.next_id()
            || record.id == u64::MAX
        {
            return Err(WakeStoreError::Malformed("push"));
        }
        // Resize only when the original writer changed its capacity. Replay
        // of a run of ordinary pushes stays linear in the number of records.
        if queue.capacity() != capacity as usize {
            *queue = DeadLetterQueue::restore(
                capacity as usize,
                queue.next_id(),
                queue.evicted_count(),
                queue.list(),
            )?;
        }
        queue.push(record.into());
    } else {
        only_keys(change, &["remove"], "remove")?;
        for id in array(change, "remove")? {
            let id = id.as_u64().ok_or(WakeStoreError::Malformed("id"))?;
            queue.remove(id).ok_or(WakeStoreError::Malformed("id"))?;
        }
    }
    Ok(())
}

fn decode_dead_letters(bytes: &[u8], capacity: usize) -> Result<DeadLetterQueue, WakeStoreError> {
    let root = parse_root(bytes, DEAD_LETTER_STORE_SCHEMA, DEAD_LETTER_STORE_VERSION)?;
    only_keys(&root, &DEAD_LETTER_ROOT_KEYS, "root")?;
    let next_id = unsigned(&root, "next_id")?;
    let evicted_count = unsigned(&root, "evicted_count")?;
    let raw_records = array(&root, "records")?;
    if raw_records.len() > MAX_DEAD_LETTER_CAPACITY {
        return Err(WakeStoreError::Malformed("records"));
    }
    let mut records = Vec::with_capacity(raw_records.len());
    let mut last_id = 0_u64;
    for raw in raw_records {
        let record = decode_dead_letter(raw)?;
        if record.id <= last_id || record.id >= next_id {
            return Err(WakeStoreError::Malformed("id"));
        }
        last_id = record.id;
        records.push(record);
    }
    Ok(DeadLetterQueue::restore(
        capacity,
        next_id,
        evicted_count,
        records,
    )?)
}

fn decode_dead_letter(raw: &Value) -> Result<DeadLetterRecord, WakeStoreError> {
    let record = object(raw, "record")?;
    only_keys(record, &DEAD_LETTER_RECORD_KEYS, "record")?;
    let id = unsigned(record, "id")?;
    if id == 0 {
        return Err(WakeStoreError::Malformed("id"));
    }
    let attempts = usize::try_from(unsigned(record, "attempts")?)
        .ok()
        .filter(|attempts| (1..=MAX_WAKE_RETRY_ATTEMPTS).contains(attempts))
        .ok_or(WakeStoreError::Malformed("attempts"))?;
    let failure_class = match text(record, "failure_class")? {
        "transient" => FailureClass::Transient,
        "permanent" => FailureClass::Permanent,
        "uncertain" => FailureClass::Uncertain,
        _ => return Err(WakeStoreError::Malformed("failure_class")),
    };
    let summary = text(record, "last_error_summary")?;
    if summary.len() > MAX_ERROR_SUMMARY_BYTES {
        return Err(WakeStoreError::Malformed("last_error_summary"));
    }
    Ok(DeadLetterRecord {
        id,
        sender: identifier(record, "sender")?,
        target: identifier(record, "target")?,
        transport_idempotency_key: identifier(record, "transport_idempotency_key")?,
        envelope: decode_envelope(field(record, "envelope")?)?,
        attempts,
        failure_class,
        last_error_code: restore_error_code(text(record, "last_error_code")?)?,
        // A hand-edited file cannot smuggle a credential back into memory.
        last_error_summary: redact_error_summary(summary),
        dead_lettered_at: timestamp(record, "dead_lettered_at")?,
    })
}

fn decode_envelope(raw: &Value) -> Result<ValidatedWakeEnvelope, WakeStoreError> {
    let envelope = object(raw, "envelope")?;
    only_keys(envelope, &ENVELOPE_KEYS, "envelope")?;
    // Re-run the full validator so the stored envelope is exactly as
    // sanitized as one accepted live.
    let candidate = WakeEnvelope {
        idempotency_key: text(envelope, "idempotency_key")?.to_string(),
        message_kind: text(envelope, "message_kind")?.to_string(),
        event_id: text(envelope, "event_id")?.to_string(),
        event_type: text(envelope, "event_type")?.to_string(),
        source_label: text(envelope, "source_label")?.to_string(),
        occurred_at: text(envelope, "occurred_at")?.to_string(),
        category: text(envelope, "category")?.to_string(),
        summary: text(envelope, "summary")?.to_string(),
    };
    let validated = candidate
        .validate()
        .map_err(|_| WakeStoreError::Malformed("envelope"))?;
    if validated.summary != candidate.summary {
        return Err(WakeStoreError::Malformed("envelope"));
    }
    Ok(validated)
}

fn restore_error_code(raw: &str) -> Result<&'static str, WakeStoreError> {
    let token = !raw.is_empty()
        && raw.len() <= MAX_ERROR_CODE_BYTES
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if !token {
        return Err(WakeStoreError::Malformed("last_error_code"));
    }
    Ok(KNOWN_ERROR_CODES
        .iter()
        .find(|known| **known == raw)
        .copied()
        .unwrap_or(RESTORED_UNKNOWN_ERROR_CODE))
}

// ---------------------------------------------------------------------------
// Policy codec
// ---------------------------------------------------------------------------

const POLICY_ROOT_KEYS: [&str; 5] = ["schema", "version", "high_water", "dedup", "storm"];
const DEDUP_KEYS: [&str; 3] = ["sender", "idempotency_key", "recorded_at"];
const STORM_KEYS: [&str; 3] = ["target", "category", "admitted_at"];

fn encode_policy_state(state: &WakePolicyState) -> Result<Vec<u8>, WakeStoreError> {
    let dedup: Vec<Value> = state
        .dedup
        .iter()
        .map(|entry| {
            json!({
                "sender": entry.sender,
                "idempotency_key": entry.idempotency_key,
                "recorded_at": timestamp_text(entry.recorded_at),
            })
        })
        .collect();
    let storm: Vec<Value> = state
        .storm
        .iter()
        .map(|entry| {
            let stamps: Vec<String> = entry
                .admitted_at
                .iter()
                .copied()
                .map(timestamp_text)
                .collect();
            json!({
                "target": entry.target,
                "category": entry.category.as_str(),
                "admitted_at": stamps,
            })
        })
        .collect();
    to_bytes(&json!({
        "schema": WAKE_POLICY_STORE_SCHEMA,
        "version": WAKE_POLICY_STORE_VERSION,
        "high_water": state.high_water.map(timestamp_text),
        "dedup": dedup,
        "storm": storm,
    }))
}

fn decode_policy_state(bytes: &[u8]) -> Result<WakePolicyState, WakeStoreError> {
    let root = parse_root(bytes, WAKE_POLICY_STORE_SCHEMA, WAKE_POLICY_STORE_VERSION)?;
    only_keys(&root, &POLICY_ROOT_KEYS, "root")?;
    let high_water = match field(&root, "high_water")? {
        Value::Null => None,
        value => Some(parse_timestamp(value, "high_water")?),
    };

    let raw_dedup = array(&root, "dedup")?;
    if raw_dedup.len() > MAX_DEDUP_CAPACITY {
        return Err(WakeStoreError::Malformed("dedup"));
    }
    let mut dedup = Vec::with_capacity(raw_dedup.len());
    for raw in raw_dedup {
        let entry = object(raw, "dedup")?;
        only_keys(entry, &DEDUP_KEYS, "dedup")?;
        dedup.push(WakeDedupEntry {
            sender: identifier(entry, "sender")?,
            idempotency_key: identifier(entry, "idempotency_key")?,
            recorded_at: timestamp(entry, "recorded_at")?,
        });
    }

    let raw_storm = array(&root, "storm")?;
    if raw_storm.len() > MAX_STORM_KEYS {
        return Err(WakeStoreError::Malformed("storm"));
    }
    let mut storm = Vec::with_capacity(raw_storm.len());
    for raw in raw_storm {
        let entry = object(raw, "storm")?;
        only_keys(entry, &STORM_KEYS, "storm")?;
        let category = WakeCategory::parse(text(entry, "category")?)
            .map_err(|_| WakeStoreError::Malformed("category"))?;
        let raw_stamps = array(entry, "admitted_at")?;
        if raw_stamps.is_empty() || raw_stamps.len() > MAX_STORM_EVENTS {
            return Err(WakeStoreError::Malformed("admitted_at"));
        }
        let admitted_at = raw_stamps
            .iter()
            .map(|stamp| parse_timestamp(stamp, "admitted_at"))
            .collect::<Result<Vec<_>, _>>()?;
        storm.push(WakeStormEntry {
            target: identifier(entry, "target")?,
            category,
            admitted_at,
        });
    }

    Ok(WakePolicyState {
        high_water,
        dedup,
        storm,
    })
}

#[cfg(test)]
mod tests;
