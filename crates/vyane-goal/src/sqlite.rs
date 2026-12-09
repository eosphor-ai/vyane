use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::types::{Type, Value};
use rusqlite::{
    Connection, ErrorCode, OptionalExtension as _, Row, Transaction, TransactionBehavior, params,
    params_from_iter,
};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use vyane_store::{EngineConfig, SchemaSpec, SqliteEngine, StoreError};

use crate::{
    AcceptanceCriterion, AcceptanceVerification, CriterionResult, CriterionStatus,
    GoalContinuityPolicy, GoalContinuitySignal, GoalContinuitySignalResult, GoalContinuityState,
    GoalContinuityStepStatus, GoalEvent, GoalEventKind, GoalPursuitCheckpoint, GoalQuery,
    GoalQuotaEvent, GoalRecord, GoalRecoveryCursor, GoalRecoveryFilter, GoalRecoveryPage,
    GoalStatus, GoalStore, GoalStoreError, GoalVerificationArtifact, MAX_VERIFIER_TIMEOUT, NewGoal,
    PursuitCheckpointStatus, Result, TakeoverApproval, TakeoverApprovalRequest,
    TakeoverApprovalStatus, TakeoverBoundTarget, TakeoverDecision, TakeoverFinish,
    TakeoverRunStatus, TakeoverSandbox,
    continuity::{ready_approval_target, state_for_event, with_ready_signal, with_step_status},
    criterion_key,
    model::{
        validate_detail, validate_goal_id, validate_lease_seconds, validate_optional_reason,
        validate_owner, validate_stage, validate_worker,
    },
    parse_command,
};

pub const SCHEMA_VERSION: u32 = 8;
const RECORD_SCHEMA: u32 = 1;
const MIGRATION_0001: &str = include_str!("../migrations/0001_goals.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_claim_lease.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_verification_artifacts.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_pursuit_checkpoint.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_recovery_indexes.sql");
const MIGRATION_0006: &str = include_str!("../migrations/0006_goal_continuity.sql");
const MIGRATION_0007: &str = include_str!("../migrations/0007_takeover_approval.sql");
const MIGRATION_0008: &str = include_str!("../migrations/0008_review_handback.sql");
const MAX_VERIFICATION_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_PLAN_SNAPSHOT_BYTES: usize = 1024 * 1024;
const VERIFICATION_ARTIFACT_PAGE: i64 = 100;

const GOAL_COLUMNS: &str = "\
    id, owner, title, description, status, priority, parent_goal_id, acceptance_json, \
    created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision, \
    completion_summary, failure_reason, pause_reason, cancel_reason, \
    claimed_by, claim_expires_at_ms, claim_generation, continuity_policy_json, \
    continuity_state_json";
/// SQLite-backed [`GoalStore`].
///
/// Writable handles share a resident [`SqliteEngine`] per database file: one
/// long-lived read-write connection (`PRAGMA synchronous = FULL`, WAL) used for
/// writes on the caller thread, plus a bounded pool of read-only WAL
/// connections for reads. Read-only handles from [`Self::open_readonly`] never
/// create an engine: each read reuses a resident engine when one exists, or
/// opens a short-lived `SQLITE_OPEN_READ_ONLY` connection under the engine's
/// per-path lifecycle and open/close locks.
#[derive(Clone)]
pub struct SqliteGoalStore {
    path: PathBuf,
    /// `None` for read-only handles, which never create or migrate the file.
    engine: Option<Arc<SqliteEngine>>,
}

const GOAL_SCHEMA_TAG: &str = "vyane-goal";
const GOAL_SCHEMA_MISMATCH: &str = "database is not a goal database";

fn goal_schema_spec() -> SchemaSpec {
    SchemaSpec {
        schema_tag: GOAL_SCHEMA_TAG,
        schema_mismatch_message: GOAL_SCHEMA_MISMATCH,
        pre_wal_check: |connection| {
            let found = user_version(connection).map_err(to_store_error)?;
            if found > SCHEMA_VERSION {
                return Err(StoreError::UnsupportedSchema {
                    found,
                    supported: SCHEMA_VERSION,
                });
            }
            Ok(())
        },
        configure_connection: |_| Ok(()),
        migrate_and_validate: |connection, path| {
            initialize_database(connection, path).map_err(to_store_error)
        },
        require_current_schema: current_schema_hook,
    }
}

fn current_schema_hook(connection: &Connection) -> vyane_store::Result<()> {
    require_current_schema(connection).map_err(to_store_error)
}

fn readonly_open_schema_hook(connection: &Connection) -> vyane_store::Result<()> {
    require_readonly_open_schema(connection).map_err(to_store_error)
}

/// Carry a [`GoalStoreError`] through a [`StoreError`] hook boundary.
///
/// Variants with a direct `StoreError` counterpart map to it; every other
/// variant is boxed inside `StoreError::Io` and recovered unchanged by
/// `From<StoreError> for GoalStoreError`.
fn to_store_error(error: GoalStoreError) -> StoreError {
    match error {
        GoalStoreError::UnsupportedSchema { found, supported } => {
            StoreError::UnsupportedSchema { found, supported }
        }
        GoalStoreError::Sqlite(error) => StoreError::Sqlite(error),
        GoalStoreError::Io(error) => StoreError::Io(error),
        other => StoreError::Io(std::io::Error::other(other)),
    }
}

/// Schema check every operation ran before it touched the database.
fn require_current_schema(connection: &Connection) -> Result<()> {
    let found = user_version(connection)?;
    if found != SCHEMA_VERSION {
        return Err(if found > SCHEMA_VERSION {
            GoalStoreError::UnsupportedSchema {
                found,
                supported: SCHEMA_VERSION,
            }
        } else {
            GoalStoreError::CorruptData(format!(
                "expected schema {SCHEMA_VERSION}, found schema {found}"
            ))
        });
    }
    Ok(())
}

/// `open_readonly` reports every schema mismatch as unsupported.
fn require_readonly_open_schema(connection: &Connection) -> Result<()> {
    let found = user_version(connection)?;
    if found != SCHEMA_VERSION {
        return Err(GoalStoreError::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Create and migrate the database on the engine's resident writer,
/// returning whether a migration ran.
///
/// Runs on cold engine initialization and again on every later
/// [`SqliteGoalStore::open`] of a resident database, so each open keeps the
/// schema validation it always had.
fn initialize_database(connection: &mut Connection, path: &Path) -> Result<bool> {
    #[cfg(windows)]
    validate_database_files(path)?;
    #[cfg(not(windows))]
    let _ = path;

    let found = user_version(connection)?;
    if found > SCHEMA_VERSION {
        return Err(GoalStoreError::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut found = user_version(&transaction)?;
    let migrated = found != SCHEMA_VERSION;
    if found == 0 {
        require_empty_schema(&transaction)?;
        transaction.execute_batch(MIGRATION_0001)?;
        found = 1;
    }
    if found == 1 {
        transaction.execute_batch(MIGRATION_0002)?;
        found = 2;
    }
    if found == 2 {
        transaction.execute_batch(MIGRATION_0003)?;
        found = 3;
    }
    if found == 3 {
        transaction.execute_batch(MIGRATION_0004)?;
        found = 4;
    }
    if found == 4 {
        transaction.execute_batch(MIGRATION_0005)?;
        found = 5;
    }
    if found == 5 {
        transaction.execute_batch(MIGRATION_0006)?;
        found = 6;
    }
    if found == 6 {
        transaction.execute_batch(MIGRATION_0007)?;
        found = 7;
    }
    if found == 7 {
        transaction.execute_batch(MIGRATION_0008)?;
        found = 8;
    }
    if found != user_version(&transaction)? {
        transaction.pragma_update(None, "user_version", found)?;
    }
    validate_schema(&transaction)?;
    #[cfg(windows)]
    validate_database_files(path)?;
    transaction.commit()?;
    #[cfg(windows)]
    validate_database_files(path)?;
    Ok(migrated)
}

fn read_only_write_error() -> GoalStoreError {
    GoalStoreError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
        Some("goal store was opened read-only".into()),
    ))
}

impl std::fmt::Debug for SqliteGoalStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteGoalStore")
            .field("path", &self.path)
            .field("read_only", &self.engine.is_none())
            .finish_non_exhaustive()
    }
}

impl SqliteGoalStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        // Reject unusable spellings (dot- or space-only components on Windows)
        // before touching the filesystem, exactly as the former lock key did.
        canonical_lock_key(&path)?;
        // An existing file goes through the engine first so a failed at-rest
        // check also forces any resident engine for it to revalidate before
        // its next operation. A missing file is created by the store's own
        // private, atomically published candidate before the engine opens it.
        // The goal database has no companion files, so the engine's own
        // strict validation of the file and its sidecars covers what the
        // store's preparation checks for an existing file.
        if !vyane_store::regular_database_file_exists(&path)? {
            prepare_database_path(&path)?;
        }
        let (engine, initialized) =
            SqliteEngine::open_or_attach(&path, goal_schema_spec(), EngineConfig::default())?;
        if !initialized {
            // A resident engine skips its migration hook on attach. Repeat the
            // same locked schema validation every open performed before the
            // engine was shared.
            engine.write_inline(|connection| initialize_database(connection, &path))?;
        }
        Ok(Self {
            path,
            engine: Some(engine),
        })
    }

    /// Open an existing goal database without creating it or migrating it.
    ///
    /// A missing file, a symlink, or a schema other than [`SCHEMA_VERSION`]
    /// fails before any write. Callers that need a migration must use [`Self::open`].
    pub fn open_readonly(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        canonical_lock_key(&path)?;
        require_existing_goal_database(&path)?;
        Self::read_without_create(&path, readonly_open_schema_hook, |connection| {
            validate_schema(connection)
        })?;
        Ok(Self { path, engine: None })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// List one bounded page of resident-recovery candidates using immutable
    /// `(priority, created_at, id)` ordering.
    pub fn list_recovery_page(
        &self,
        owner: &str,
        filter: &GoalRecoveryFilter,
        after: Option<&GoalRecoveryCursor>,
        limit: usize,
    ) -> Result<GoalRecoveryPage> {
        validate_owner(owner)?;
        if !(1..=1_000).contains(&limit) {
            return Err(GoalStoreError::InvalidInput(
                "goal recovery page limit must be between 1 and 1000".into(),
            ));
        }
        if let Some(after) = after {
            after.validate()?;
        }
        self.read(|connection| {
            let mut sql = format!(
                "SELECT {GOAL_COLUMNS} FROM goals INDEXED BY goals_owner_queue_idx \
             WHERE owner = ? AND status = 'in_progress'"
            );
            let mut values = vec![Value::Text(owner.to_string())];
            match filter {
                GoalRecoveryFilter::ActiveWorker { worker_id, .. } => validate_worker(worker_id)?,
                GoalRecoveryFilter::Available { .. } => {}
            }
            if let Some(after) = after {
                sql.push_str(
                    " AND (priority > ? OR (priority = ? AND created_at_ms > ?) OR \
                 (priority = ? AND created_at_ms = ? AND id > ?))",
                );
                let priority = Value::Integer(i64::from(after.priority));
                let created_at = Value::Integer(after.created_at.timestamp_millis());
                values.extend([
                    priority.clone(),
                    priority.clone(),
                    created_at.clone(),
                    priority,
                    created_at,
                    Value::Text(after.id.clone()),
                ]);
            }
            sql.push_str(" ORDER BY priority ASC, created_at_ms ASC, id ASC LIMIT ?");
            values.push(Value::Integer(i64::try_from(limit).map_err(|_| {
                GoalStoreError::InvalidInput("goal recovery page limit is outside range".into())
            })?));
            let mut statement = connection.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(values), row_to_record)?;
            let examined = rows
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(GoalStoreError::from)?;
            let next = (examined.len() == limit)
                .then(|| examined.last().map(GoalRecoveryCursor::from))
                .flatten();
            let candidates = examined
                .into_iter()
                .filter(|goal| match filter {
                    GoalRecoveryFilter::ActiveWorker { worker_id, at } => {
                        goal.claimed_by.as_deref() == Some(worker_id.as_str())
                            && goal.lease_active(*at)
                    }
                    GoalRecoveryFilter::Available { at } => !goal.lease_active(*at),
                })
                .collect();
            Ok(GoalRecoveryPage { candidates, next })
        })
    }

    /// Claim queued work only when the same write transaction observes no
    /// resident-recovery candidate. Temporarily cooling goals may be excluded;
    /// the exclusion set is deliberately bounded by the resident supervisor.
    pub fn claim_next_if_no_recovery(
        &self,
        owner: &str,
        worker_id: &str,
        lease_seconds: u64,
        excluded_goal_ids: &[String],
        at: DateTime<Utc>,
    ) -> Result<Option<GoalRecord>> {
        validate_owner(owner)?;
        validate_worker(worker_id)?;
        validate_lease_seconds(lease_seconds)?;
        if excluded_goal_ids.len() > 256 {
            return Err(GoalStoreError::InvalidInput(
                "goal recovery exclusions must contain at most 256 ids".into(),
            ));
        }
        for id in excluded_goal_ids {
            validate_goal_id(id)?;
        }
        let occurred_at = normalize_timestamp(at)?;
        self.write(|transaction| {
            if recovery_candidate_exists(
                &transaction,
                owner,
                worker_id,
                occurred_at,
                excluded_goal_ids,
            )? {
                return Ok(None);
            }
            let sql = format!(
                "SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?1 AND status = 'queued' \
             ORDER BY priority ASC, created_at_ms ASC, id ASC LIMIT 1"
            );
            let Some(before) = transaction
                .query_row(&sql, [owner], row_to_record)
                .optional()?
            else {
                return Ok(None);
            };
            let (after, _) = mutate_in_transaction(
                &transaction,
                &before,
                GoalEventKind::Claimed,
                "claim",
                occurred_at,
                apply_claim(worker_id, lease_seconds),
            )?;
            transaction.commit()?;
            Ok(Some(after))
        })
    }

    /// Run a read in one read transaction after the per-operation schema
    /// check, so every statement of a multi-query read sees one snapshot.
    ///
    /// Writable handles read on a pooled WAL connection of their resident
    /// engine. Read-only handles reuse a resident engine when one exists and
    /// otherwise open a short-lived read-only connection.
    fn read<T>(&self, operation: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        match &self.engine {
            Some(engine) => engine.read(|connection| {
                let snapshot = connection.transaction()?;
                let value = operation(&snapshot)?;
                snapshot.commit()?;
                Ok(value)
            }),
            None => Self::read_without_create(&self.path, current_schema_hook, operation),
        }
    }

    fn read_without_create<T>(
        path: &Path,
        schema_check: fn(&Connection) -> vyane_store::Result<()>,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        #[cfg(windows)]
        require_existing_goal_database(path)?;
        let value = SqliteEngine::read_readonly_without_create::<T, GoalStoreError>(
            path,
            GOAL_SCHEMA_TAG,
            GOAL_SCHEMA_MISMATCH,
            |_| Ok(()),
            schema_check,
            |connection| {
                let snapshot = connection.unchecked_transaction()?;
                let value = operation(&snapshot)?;
                snapshot.commit()?;
                Ok(value)
            },
        )?;
        match value {
            Some(value) => Ok(value),
            None => {
                require_existing_goal_database(path)?;
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "goal database does not exist",
                )
                .into())
            }
        }
    }

    /// Run a write inside a `BEGIN IMMEDIATE` transaction on the resident
    /// writer connection, after the per-operation schema check inside that
    /// transaction. The operation commits explicitly; returning early drops
    /// the transaction and rolls it back.
    fn write<T>(&self, operation: impl FnOnce(Transaction<'_>) -> Result<T>) -> Result<T> {
        let Some(engine) = &self.engine else {
            return Err(read_only_write_error());
        };
        engine.write_inline(|connection| {
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Checked inside `BEGIN IMMEDIATE` so a schema upgrade committed
            // while this write waited for the lock is still rejected.
            require_current_schema(&transaction)?;
            operation(transaction)
        })
    }

    fn mutate<F>(
        &self,
        owner: &str,
        id: &str,
        kind: GoalEventKind,
        operation: &'static str,
        occurred_at: DateTime<Utc>,
        mutation: F,
    ) -> Result<(GoalRecord, GoalEvent)>
    where
        F: FnOnce(
            &GoalRecord,
            &mut GoalRecord,
            DateTime<Utc>,
            DateTime<Utc>,
        ) -> Result<(Option<String>, Option<String>)>,
    {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        let occurred_at = normalize_timestamp(occurred_at)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            let (after, event) = mutate_in_transaction(
                &transaction,
                &before,
                kind,
                operation,
                occurred_at,
                mutation,
            )?;
            transaction.commit()?;
            Ok((after, event))
        })
    }
}

fn recovery_candidate_exists(
    transaction: &Transaction<'_>,
    owner: &str,
    worker_id: &str,
    at: DateTime<Utc>,
    excluded_goal_ids: &[String],
) -> Result<bool> {
    let exclusions = if excluded_goal_ids.is_empty() {
        String::new()
    } else {
        format!(
            " AND id NOT IN ({})",
            vec!["?"; excluded_goal_ids.len()].join(",")
        )
    };
    let checks = [
        (
            "goals_owner_worker_lease_idx",
            "claimed_by = ? AND claim_expires_at_ms > ?",
            Some(worker_id),
        ),
        ("goals_owner_worker_lease_idx", "claimed_by IS NULL", None),
        ("goals_owner_lease_idx", "claim_expires_at_ms <= ?", None),
    ];
    for (index, predicate, worker) in checks {
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM goals INDEXED BY {index} \
             WHERE owner = ? AND status = 'in_progress' AND {predicate}{exclusions})"
        );
        let mut values = vec![Value::Text(owner.to_string())];
        if let Some(worker) = worker {
            values.push(Value::Text(worker.to_string()));
        }
        if predicate.contains("claim_expires_at_ms") {
            values.push(Value::Integer(at.timestamp_millis()));
        }
        values.extend(excluded_goal_ids.iter().cloned().map(Value::Text));
        let exists: bool =
            transaction.query_row(&sql, params_from_iter(values), |row| row.get(0))?;
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}

fn mutate_in_transaction<F>(
    transaction: &Transaction<'_>,
    before: &GoalRecord,
    kind: GoalEventKind,
    operation: &'static str,
    occurred_at: DateTime<Utc>,
    mutation: F,
) -> Result<(GoalRecord, GoalEvent)>
where
    F: FnOnce(
        &GoalRecord,
        &mut GoalRecord,
        DateTime<Utc>,
        DateTime<Utc>,
    ) -> Result<(Option<String>, Option<String>)>,
{
    // effective_at is monotonic for event ordering / updated_at.
    // lease_at is the caller's unclamped time for lease evaluation so a prior
    // future-dated write cannot false-expire an otherwise active lease.
    let effective_at = std::cmp::max(occurred_at, before.updated_at);
    let lease_at = occurred_at;
    let mut after = before.clone();
    let (stage, detail) =
        mutation(before, &mut after, effective_at, lease_at).map_err(|error| match error {
            GoalStoreError::InvalidStatus { .. } => GoalStoreError::InvalidStatus {
                id: before.id.clone(),
                operation,
                status: before.status,
            },
            other => other,
        })?;
    after.revision = before
        .revision
        .checked_add(1)
        .ok_or_else(|| GoalStoreError::CorruptData("goal revision overflow".into()))?;
    after.updated_at = effective_at;
    update_snapshot(transaction, before, &after)?;
    let event = insert_event(
        transaction,
        &after,
        kind,
        Some(before.status),
        effective_at,
        stage.as_deref(),
        detail.as_deref(),
    )?;
    Ok((after, event))
}

/// Event `stage` and `detail` annotations produced by a mutation closure.
type EventAnnotations = (Option<String>, Option<String>);

/// Shared claim mutation used by both `claim` and `claim_next`.
fn apply_claim<'a>(
    worker_id: &'a str,
    lease_seconds: u64,
) -> impl FnOnce(&GoalRecord, &mut GoalRecord, DateTime<Utc>, DateTime<Utc>) -> Result<EventAnnotations>
+ 'a {
    move |before, after, effective_at, lease_at| {
        match before.status {
            GoalStatus::Queued => {}
            GoalStatus::InProgress if before.claimed_by.is_none() => {}
            GoalStatus::InProgress if before.lease_active(lease_at) => {
                return Err(GoalStoreError::LeaseHeld {
                    id: before.id.clone(),
                    held_by: before
                        .claimed_by
                        .clone()
                        .unwrap_or_else(|| "unknown".into()),
                });
            }
            _ => {
                // An expired tenure keeps its holder identity and must use
                // reclaim. Only genuinely unleased in_progress work (manual
                // start or resume) may establish a fresh claim here.
                return Err(GoalStoreError::InvalidStatus {
                    id: before.id.clone(),
                    operation: "claim",
                    status: before.status,
                });
            }
        }
        // Lease expiry is computed from the caller's time, not the monotonic clamp.
        grant_lease(after, worker_id, lease_seconds, lease_at)?;
        if after.started_at.is_none() {
            after.started_at = Some(effective_at);
        }
        Ok((None, Some(worker_id.to_string())))
    }
}

fn grant_lease(
    after: &mut GoalRecord,
    worker_id: &str,
    lease_seconds: u64,
    lease_at: DateTime<Utc>,
) -> Result<()> {
    after.status = GoalStatus::InProgress;
    after.claimed_by = Some(worker_id.to_string());
    after.claim_expires_at = Some(lease_expiry(lease_at, lease_seconds)?);
    after.claim_generation = after
        .claim_generation
        .checked_add(1)
        .ok_or_else(|| GoalStoreError::CorruptData("claim generation overflow".into()))?;
    Ok(())
}

/// Fence for every non-claim write path: while an active lease is held, only
/// the holder may mutate the goal. A stale worker whose lease was reclaimed
/// (its `claim_generation` superseded) no longer matches `claimed_by` and is
/// rejected, as is any anonymous caller.
///
/// `at` must be the caller's unclamped time (`lease_at` / `occurred_at`), not the
/// monotonic `effective_at` used for event ordering — otherwise a prior
/// future-dated write can make an unexpired lease appear expired.
fn ensure_lease_holder(
    record: &GoalRecord,
    worker_id: Option<&str>,
    at: DateTime<Utc>,
) -> Result<()> {
    if record.lease_active(at) {
        let holder = record.claimed_by.as_deref().unwrap_or("unknown");
        if worker_id != Some(holder) {
            return Err(GoalStoreError::LeaseHeld {
                id: record.id.clone(),
                held_by: holder.to_string(),
            });
        }
    }
    Ok(())
}

fn ensure_substantive_acceptance_criteria(criteria: &[AcceptanceCriterion]) -> Result<()> {
    if criteria
        .iter()
        .any(|criterion| criterion.kind.trim().is_empty() || criterion.target.trim().is_empty())
    {
        return Err(GoalStoreError::CorruptData(
            "acceptance criteria must not be empty or whitespace".into(),
        ));
    }
    Ok(())
}

fn validate_verification_against_goal(
    goal: &GoalRecord,
    verification: &AcceptanceVerification,
    pinned_workdir: &Path,
) -> Result<()> {
    if verification.goal_id != goal.id {
        return Err(GoalStoreError::InvalidInput(
            "verification goal id does not match the persisted goal".into(),
        ));
    }
    let mut seen = HashSet::new();
    for result in &verification.results {
        validate_verification_result(goal, result, &mut seen, pinned_workdir)?;
    }
    let expected_all_satisfied = !goal.acceptance_criteria.is_empty()
        && verification.results.len() == goal.acceptance_criteria.len()
        && verification
            .results
            .iter()
            .all(|result| result.status == CriterionStatus::Satisfied);
    if verification.all_satisfied != expected_all_satisfied {
        return Err(GoalStoreError::InvalidInput(
            "verification all_satisfied flag does not match the durable result set".into(),
        ));
    }
    Ok(())
}

fn validate_verification_result(
    goal: &GoalRecord,
    result: &CriterionResult,
    seen: &mut HashSet<usize>,
    pinned_workdir: &Path,
) -> Result<()> {
    if !seen.insert(result.criterion_index) {
        return Err(GoalStoreError::InvalidInput(format!(
            "verification result index {} is duplicated",
            result.criterion_index
        )));
    }
    let Some(criterion) = goal.acceptance_criteria.get(result.criterion_index) else {
        return Err(GoalStoreError::InvalidInput(format!(
            "verification result index {} is out of range for {} criteria",
            result.criterion_index,
            goal.acceptance_criteria.len()
        )));
    };
    let expected_kind = criterion.kind.trim();
    let expected_target = criterion.target.trim();
    if result.kind.trim() != expected_kind || result.target.trim() != expected_target {
        return Err(GoalStoreError::InvalidInput(format!(
            "verification result {} is not bound to the current acceptance criterion",
            result.criterion_index
        )));
    }
    let expected_key = criterion_key(result.criterion_index, criterion);
    if result.criterion_key != expected_key {
        return Err(GoalStoreError::InvalidInput(format!(
            "verification result {} criterion key does not match the current goal",
            result.criterion_index
        )));
    }
    if result.status == CriterionStatus::Satisfied {
        validate_satisfied_result_for_criterion(criterion, result, pinned_workdir)?;
    }
    Ok(())
}

fn validate_satisfied_result_for_criterion(
    criterion: &AcceptanceCriterion,
    result: &CriterionResult,
    pinned_workdir: &Path,
) -> Result<()> {
    match result.kind.trim() {
        "manual-confirm" => Err(GoalStoreError::InvalidInput(
            "manual-confirm cannot be marked satisfied through verification artifacts; waive the criterion instead".into(),
        )),
        "test-passes" | "custom" => {
            // AcceptanceVerifier re-reports already-satisfied criteria without
            // command evidence. Allow that bookkeeping payload only when the
            // criterion is already marked satisfied; it never unlocks completion
            // on its own because completion counts only re-runnable evidence.
            if criterion.satisfied_at.is_some()
                && result.command.is_empty()
                && result.exit_code.is_none()
                && result.detail == "criterion already satisfied"
            {
                return Ok(());
            }
            validate_command_result_binding(result, pinned_workdir)
        }
        _ => Err(GoalStoreError::InvalidInput(format!(
            "unsupported acceptance criterion kind `{}` cannot be marked satisfied",
            result.kind.trim()
        ))),
    }
}

/// Static checks for a satisfied command result. This does not spawn.
fn validate_command_result_binding(result: &CriterionResult, pinned_workdir: &Path) -> Result<()> {
    let expected = parse_command(result.target.trim()).ok_or_else(|| {
        GoalStoreError::InvalidInput(
            "command acceptance criteria require a cmd: target with non-empty argv".into(),
        )
    })?;
    if result.command != expected {
        return Err(GoalStoreError::InvalidInput(
            "satisfied command verification command must match the criterion target".into(),
        ));
    }
    if result.exit_code != Some(0) {
        return Err(GoalStoreError::InvalidInput(
            "satisfied command verification requires exit_code 0".into(),
        ));
    }
    if result.cwd.trim().is_empty() {
        return Err(GoalStoreError::InvalidInput(
            "satisfied command verification requires a non-empty cwd".into(),
        ));
    }
    let pinned = canonical_directory(pinned_workdir).map_err(|_| {
        GoalStoreError::InvalidInput(
            "pinned verification workdir must be an existing directory".into(),
        )
    })?;
    let cwd = canonical_directory(Path::new(result.cwd.trim())).map_err(|_| {
        GoalStoreError::InvalidInput(
            "satisfied command verification cwd must be an existing directory".into(),
        )
    })?;
    if pinned != cwd {
        return Err(GoalStoreError::InvalidInput(
            "satisfied command verification cwd does not match the pinned workdir".into(),
        ));
    }
    Ok(())
}

fn canonical_directory(path: &Path) -> std::result::Result<PathBuf, ()> {
    let canonical = std::fs::canonicalize(path).map_err(|_| ())?;
    if canonical.is_dir() {
        Ok(canonical)
    } else {
        Err(())
    }
}

fn command_result_needs_rerun(criterion: &AcceptanceCriterion, result: &CriterionResult) -> bool {
    matches!(result.kind.trim(), "test-passes" | "custom")
        && result.status == CriterionStatus::Satisfied
        && !(criterion.satisfied_at.is_some()
            && result.command.is_empty()
            && result.exit_code.is_none()
            && result.detail == "criterion already satisfied")
}

/// Re-run satisfied command evidence outside any SQLite write transaction.
///
/// The caller has already checked that each artifact cwd canonicalizes to
/// `pinned_workdir`. A non-zero exit or a containment failure rejects the
/// artifact. OS errors are not copied into the returned message.
fn rerun_satisfied_commands(
    goal: &GoalRecord,
    verification: &AcceptanceVerification,
    pinned_workdir: &Path,
) -> Result<()> {
    let pinned = canonical_directory(pinned_workdir).map_err(|_| {
        GoalStoreError::InvalidInput(
            "pinned verification workdir must be an existing directory".into(),
        )
    })?;
    for result in &verification.results {
        let Some(criterion) = goal.acceptance_criteria.get(result.criterion_index) else {
            continue;
        };
        if !command_result_needs_rerun(criterion, result) {
            continue;
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        match crate::acceptance::run_contained_command(
            &result.command,
            &pinned,
            MAX_VERIFIER_TIMEOUT,
            &cancel,
            false,
        ) {
            Ok(output) if output.success => {}
            Ok(_) => {
                return Err(GoalStoreError::InvalidInput(
                    "satisfied command verification re-run did not exit 0".into(),
                ));
            }
            Err(crate::acceptance::ContainedCommandError::TimedOut) => {
                return Err(GoalStoreError::InvalidInput(
                    "satisfied command verification re-run timed out".into(),
                ));
            }
            Err(
                crate::acceptance::ContainedCommandError::PollFailed
                | crate::acceptance::ContainedCommandError::ReapFailed
                | crate::acceptance::ContainedCommandError::Cancelled,
            ) => {
                return Err(GoalStoreError::InvalidInput(
                    "satisfied command verification re-run failed".into(),
                ));
            }
            Err(
                crate::acceptance::ContainedCommandError::SpawnFailed
                | crate::acceptance::ContainedCommandError::Unsupported,
            ) => {
                return Err(GoalStoreError::InvalidInput(
                    "satisfied command verification failed to spawn".into(),
                ));
            }
            #[cfg(windows)]
            Err(
                crate::acceptance::ContainedCommandError::NotFound
                | crate::acceptance::ContainedCommandError::LaunchRejected(_),
            ) => {
                return Err(GoalStoreError::InvalidInput(
                    "satisfied command verification failed to spawn".into(),
                ));
            }
        }
    }
    Ok(())
}

fn ensure_verification_writable(
    goal: &GoalRecord,
    id: &str,
    worker_id: Option<&str>,
    at: DateTime<Utc>,
    operation: &'static str,
    require_active_lease: bool,
) -> Result<()> {
    if goal.status != GoalStatus::InProgress {
        return Err(GoalStoreError::InvalidStatus {
            id: id.to_string(),
            operation,
            status: goal.status,
        });
    }
    ensure_lease_holder(goal, worker_id, at)?;
    if require_active_lease && !goal.lease_active(at) {
        return Err(GoalStoreError::LeaseExpired { id: id.to_string() });
    }
    Ok(())
}

fn result_unlocks_completion(result: &CriterionResult) -> bool {
    result.status == CriterionStatus::Satisfied
        && matches!(result.kind.trim(), "test-passes" | "custom")
        && !result.command.is_empty()
        && result.exit_code == Some(0)
        && !result.cwd.trim().is_empty()
        && parse_command(result.target.trim()).is_some_and(|expected| expected == result.command)
}

/// Indices of acceptance criteria that have durable independent verifier
/// evidence (`CriterionStatus::Satisfied` with re-runnable command evidence).
/// Empty already-satisfied re-reports and manual-confirm payloads never unlock
/// completion by themselves.
fn verifier_satisfied_indices(
    transaction: &Transaction<'_>,
    owner: &str,
    goal_id: &str,
) -> Result<HashSet<usize>> {
    let mut statement = transaction.prepare(
        "SELECT payload_json, payload_sha256 FROM goal_verifications \
         WHERE owner = ?1 AND goal_id = ?2 ORDER BY sequence ASC",
    )?;
    let rows = statement.query_map(params![owner, goal_id], |row| {
        let payload_json: String = row.get(0)?;
        let payload_sha256: String = row.get(1)?;
        Ok((payload_json, payload_sha256))
    })?;
    let mut satisfied = HashSet::new();
    for row in rows {
        let (payload_json, payload_sha256) = row?;
        if hex_digest(payload_json.as_bytes()) != payload_sha256 {
            return Err(GoalStoreError::CorruptData(
                "verification artifact digest mismatch".into(),
            ));
        }
        let verification: AcceptanceVerification =
            serde_json::from_str(&payload_json).map_err(|error| {
                GoalStoreError::CorruptData(format!(
                    "verification artifact payload is not valid JSON: {error}"
                ))
            })?;
        for result in verification.results {
            if result_unlocks_completion(&result) {
                satisfied.insert(result.criterion_index);
            }
        }
    }
    Ok(satisfied)
}

fn validate_optional_worker(worker_id: Option<&str>) -> Result<()> {
    if let Some(worker_id) = worker_id {
        validate_worker(worker_id)?;
    }
    Ok(())
}

/// Release the lease without touching `claim_generation` (the tenure history
/// stays monotonic and auditable).
fn clear_lease(after: &mut GoalRecord) {
    after.claimed_by = None;
    after.claim_expires_at = None;
}

fn lease_expiry(from: DateTime<Utc>, lease_seconds: u64) -> Result<DateTime<Utc>> {
    let seconds = i64::try_from(lease_seconds)
        .map_err(|_| GoalStoreError::InvalidInput("lease duration overflow".into()))?;
    from.checked_add_signed(chrono::TimeDelta::seconds(seconds))
        .ok_or_else(|| {
            GoalStoreError::InvalidInput("lease expiry is outside the supported range".into())
        })
}

impl GoalStore for SqliteGoalStore {
    fn create(&self, owner: &str, mut goal: NewGoal) -> Result<GoalRecord> {
        validate_owner(owner)?;
        goal.created_at = normalize_timestamp(goal.created_at)?;
        goal.validate()?;
        let id = goal
            .id
            .take()
            .unwrap_or_else(|| format!("goal-{}", Uuid::now_v7()));
        validate_goal_id(&id)?;
        let record = GoalRecord {
            id,
            owner: owner.to_string(),
            title: goal.title,
            description: goal.description,
            status: GoalStatus::Queued,
            priority: goal.priority,
            parent_goal_id: goal.parent_goal_id,
            acceptance_criteria: goal.acceptance_criteria,
            continuity_policy: goal.continuity_policy,
            continuity_state: None,
            created_at: goal.created_at,
            started_at: None,
            updated_at: goal.created_at,
            finished_at: None,
            revision: 0,
            completion_summary: None,
            failure_reason: None,
            pause_reason: None,
            cancel_reason: None,
            claimed_by: None,
            claim_expires_at: None,
            claim_generation: 0,
        };
        self.write(|transaction| {
            let acceptance_json = serde_json::to_string(&record.acceptance_criteria)?;
            let continuity_policy_json = record
                .continuity_policy
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            let inserted = transaction.execute(
            "INSERT INTO goals (owner, id, record_schema, title, description, status, priority, \
             parent_goal_id, acceptance_json, created_at_ms, started_at_ms, updated_at_ms, \
             finished_at_ms, revision, completion_summary, failure_reason, pause_reason, \
             cancel_reason, continuity_policy_json, continuity_state_json) VALUES \
             (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?10, NULL, 0, NULL, NULL, \
              NULL, NULL, ?11, NULL)",
            params![
                record.owner,
                record.id,
                RECORD_SCHEMA,
                record.title,
                record.description,
                record.status.as_str(),
                record.priority,
                record.parent_goal_id,
                acceptance_json,
                record.created_at.timestamp_millis(),
                continuity_policy_json,
            ],
        );
            if let Err(error) = inserted {
                return Err(map_create_error(error, &record.id));
            }
            insert_event(
                &transaction,
                &record,
                GoalEventKind::Created,
                None,
                record.created_at,
                None,
                None,
            )?;
            transaction.commit()?;
            Ok(record)
        })
    }

    fn get(&self, owner: &str, id: &str) -> Result<Option<GoalRecord>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        self.read(|connection| get_in_connection(connection, owner, id))
    }

    fn continuity_projection_snapshot(
        &self,
        owner: &str,
        id: &str,
    ) -> Result<Option<crate::GoalContinuityProjectionSnapshot>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        self.read(|transaction| {
            let Some(goal) = get_in_transaction(transaction, owner, id)? else {
                return Ok(None);
            };
            let approvals = list_takeover_approvals_in_connection(transaction, owner, Some(id))?;
            Ok(Some(crate::GoalContinuityProjectionSnapshot {
                goal,
                approvals,
            }))
        })
    }

    fn list(&self, owner: &str, query: &GoalQuery) -> Result<Vec<GoalRecord>> {
        validate_owner(owner)?;
        query.validate()?;
        self.read(|connection| {
            let mut sql = format!("SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?");
            let mut values = vec![Value::Text(owner.to_string())];
            if !query.statuses.is_empty() {
                sql.push_str(" AND status IN (");
                sql.push_str(&vec!["?"; query.statuses.len()].join(","));
                sql.push(')');
                values.extend(
                    query
                        .statuses
                        .iter()
                        .map(|status| Value::Text(status.as_str().to_string())),
                );
            }
            if let Some(parent) = &query.parent_goal_id {
                sql.push_str(" AND parent_goal_id = ?");
                values.push(Value::Text(parent.clone()));
            }
            sql.push_str(" ORDER BY priority ASC, updated_at_ms DESC, id ASC");
            if query.limit > 0 {
                sql.push_str(" LIMIT ?");
                values.push(Value::Integer(i64::try_from(query.limit).map_err(
                    |_| GoalStoreError::InvalidInput("limit is outside the supported range".into()),
                )?));
            }
            let mut statement = connection.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(values), row_to_record)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(GoalStoreError::from)
        })
    }

    fn next_queued(&self, owner: &str) -> Result<Option<GoalRecord>> {
        validate_owner(owner)?;
        self.read(|connection| {
            let sql = format!(
                "SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?1 AND status = 'queued' \
             ORDER BY priority ASC, created_at_ms ASC, id ASC LIMIT 1"
            );
            connection
                .query_row(&sql, [owner], row_to_record)
                .optional()
                .map_err(GoalStoreError::from)
        })
    }

    fn claim(
        &self,
        owner: &str,
        id: &str,
        worker_id: &str,
        lease_seconds: u64,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_worker(worker_id)?;
        validate_lease_seconds(lease_seconds)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Claimed,
            "claim",
            at,
            apply_claim(worker_id, lease_seconds),
        )
        .map(|(record, _)| record)
    }

    fn claim_next(
        &self,
        owner: &str,
        worker_id: &str,
        lease_seconds: u64,
        at: DateTime<Utc>,
    ) -> Result<Option<GoalRecord>> {
        validate_owner(owner)?;
        validate_worker(worker_id)?;
        validate_lease_seconds(lease_seconds)?;
        let occurred_at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let sql = format!(
                "SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?1 AND status = 'queued' \
             ORDER BY priority ASC, created_at_ms ASC, id ASC LIMIT 1"
            );
            let Some(before) = transaction
                .query_row(&sql, [owner], row_to_record)
                .optional()?
            else {
                return Ok(None);
            };
            let (after, _event) = mutate_in_transaction(
                &transaction,
                &before,
                GoalEventKind::Claimed,
                "claim",
                occurred_at,
                apply_claim(worker_id, lease_seconds),
            )?;
            transaction.commit()?;
            Ok(Some(after))
        })
    }

    fn renew_lease(
        &self,
        owner: &str,
        id: &str,
        worker_id: &str,
        lease_seconds: u64,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_worker(worker_id)?;
        validate_lease_seconds(lease_seconds)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::LeaseRenewed,
            "renew the lease on",
            at,
            |before, after, _effective_at, lease_at| {
                if before.status != GoalStatus::InProgress {
                    return Err(GoalStoreError::InvalidStatus {
                        id: before.id.clone(),
                        operation: "renew the lease on",
                        status: before.status,
                    });
                }
                let Some(holder) = before.claimed_by.as_deref() else {
                    return Err(GoalStoreError::InvalidStatus {
                        id: before.id.clone(),
                        operation: "renew the lease on",
                        status: before.status,
                    });
                };
                if holder != worker_id {
                    return Err(GoalStoreError::LeaseHeld {
                        id: before.id.clone(),
                        held_by: holder.to_string(),
                    });
                }
                if !before.lease_active(lease_at) {
                    return Err(GoalStoreError::LeaseExpired {
                        id: before.id.clone(),
                    });
                }
                after.claim_expires_at = Some(lease_expiry(lease_at, lease_seconds)?);
                Ok((None, Some(worker_id.to_string())))
            },
        )
        .map(|(record, _)| record)
    }

    fn reclaim(
        &self,
        owner: &str,
        id: &str,
        worker_id: &str,
        lease_seconds: u64,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_worker(worker_id)?;
        validate_lease_seconds(lease_seconds)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Reclaimed,
            "reclaim",
            at,
            |before, after, effective_at, lease_at| {
                if before.status != GoalStatus::InProgress || before.claimed_by.is_none() {
                    return Err(GoalStoreError::InvalidStatus {
                        id: before.id.clone(),
                        operation: "reclaim",
                        status: before.status,
                    });
                }
                if before.lease_active(lease_at) {
                    return Err(GoalStoreError::LeaseHeld {
                        id: before.id.clone(),
                        held_by: before
                            .claimed_by
                            .clone()
                            .unwrap_or_else(|| "unknown".into()),
                    });
                }
                grant_lease(after, worker_id, lease_seconds, lease_at)?;
                if after.started_at.is_none() {
                    after.started_at = Some(effective_at);
                }
                Ok((None, Some(worker_id.to_string())))
            },
        )
        .map(|(record, _)| record)
    }

    fn satisfy_criterion(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        index: usize,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_optional_worker(worker_id)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::CriterionSatisfied,
            "satisfy a criterion on",
            at,
            |before, after, effective_at, lease_at| {
                if before.status != GoalStatus::InProgress {
                    return Err(GoalStoreError::InvalidStatus {
                        id: before.id.clone(),
                        operation: "satisfy a criterion on",
                        status: before.status,
                    });
                }
                ensure_lease_holder(before, worker_id, lease_at)?;
                let total = before.acceptance_criteria.len();
                let Some(criterion) = after.acceptance_criteria.get_mut(index) else {
                    return Err(GoalStoreError::InvalidInput(format!(
                        "criterion index {index} is out of range for {total} criteria"
                    )));
                };
                if criterion.satisfied_at.is_some() {
                    return Err(GoalStoreError::InvalidInput(format!(
                        "criterion {index} is already satisfied"
                    )));
                }
                criterion.satisfied_at = Some(effective_at);
                let stage = criterion.kind.clone();
                let detail = criterion.target.clone();
                Ok((Some(stage), Some(detail)))
            },
        )
        .map(|(record, _)| record)
    }

    fn record_verification(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        verification: &AcceptanceVerification,
        pinned_workdir: &Path,
        at: DateTime<Utc>,
    ) -> Result<GoalVerificationArtifact> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        validate_optional_worker(worker_id)?;
        let at = normalize_timestamp(at)?;
        let prepared = self
            .read(|connection| get_in_connection(connection, owner, id))?
            .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
        ensure_verification_writable(
            &prepared,
            id,
            worker_id,
            at,
            "record verification for",
            false,
        )?;
        validate_verification_against_goal(&prepared, verification, pinned_workdir)?;
        rerun_satisfied_commands(&prepared, verification, pinned_workdir)?;
        self.write(|transaction| {
            let goal = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            let recorded_at = at;
            ensure_verification_writable(
                &goal,
                id,
                worker_id,
                recorded_at,
                "record verification for",
                false,
            )?;
            // The criterion binding is checked again under the write lock. A change
            // since the re-run fails the write; nothing is spawned while it is held.
            validate_verification_against_goal(&goal, verification, pinned_workdir)?;
            let payload_json = serde_json::to_string(verification)?;
            if payload_json.len() > MAX_VERIFICATION_PAYLOAD_BYTES {
                return Err(GoalStoreError::InvalidInput(format!(
                    "verification artifact exceeds {MAX_VERIFICATION_PAYLOAD_BYTES} bytes"
                )));
            }
            let payload_sha256 = hex_digest(payload_json.as_bytes());
            let artifact = GoalVerificationArtifact {
                sequence: 0,
                verification_id: format!("verification-{}", Uuid::now_v7()),
                owner: owner.to_string(),
                goal_id: id.to_string(),
                recorded_at,
                worker_id: worker_id.map(ToOwned::to_owned),
                verification: verification.clone(),
                payload_sha256,
            };
            transaction.execute(
                "INSERT INTO goal_verifications (verification_id, owner, goal_id, recorded_at_ms, \
             worker_id, payload_json, payload_sha256) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    artifact.verification_id,
                    artifact.owner,
                    artifact.goal_id,
                    artifact.recorded_at.timestamp_millis(),
                    artifact.worker_id,
                    payload_json,
                    artifact.payload_sha256,
                ],
            )?;
            let sequence = u64::try_from(transaction.last_insert_rowid()).map_err(|_| {
                GoalStoreError::CorruptData(
                    "verification sequence is outside supported range".into(),
                )
            })?;
            transaction.commit()?;
            Ok(GoalVerificationArtifact {
                sequence,
                ..artifact
            })
        })
    }

    fn record_pursuit_verification(
        &self,
        owner: &str,
        id: &str,
        worker_id: &str,
        verification: &AcceptanceVerification,
        pinned_workdir: &Path,
        checkpoint: &GoalPursuitCheckpoint,
        detail: &str,
        at: DateTime<Utc>,
    ) -> Result<(GoalVerificationArtifact, GoalPursuitCheckpoint, GoalEvent)> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        validate_worker(worker_id)?;
        validate_detail(detail)?;
        checkpoint.validate()?;
        if checkpoint.owner != owner
            || checkpoint.goal_id != id
            || checkpoint.worker_id != worker_id
        {
            return Err(GoalStoreError::InvalidInput(
                "pursuit checkpoint identity does not match the write scope".into(),
            ));
        }
        let occurred_at = normalize_timestamp(at)?;
        let prepared = self
            .read(|connection| get_in_connection(connection, owner, id))?
            .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
        ensure_verification_writable(
            &prepared,
            id,
            Some(worker_id),
            occurred_at,
            "record pursuit verification for",
            true,
        )?;
        if checkpoint.goal_revision != prepared.revision
            || checkpoint.claim_generation != prepared.claim_generation
        {
            return Err(GoalStoreError::CheckpointConflict { id: id.to_string() });
        }
        validate_verification_against_goal(&prepared, verification, pinned_workdir)?;
        rerun_satisfied_commands(&prepared, verification, pinned_workdir)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            ensure_verification_writable(
                &before,
                id,
                Some(worker_id),
                occurred_at,
                "record pursuit verification for",
                true,
            )?;
            if checkpoint.goal_revision != before.revision
                || checkpoint.claim_generation != before.claim_generation
            {
                return Err(GoalStoreError::CheckpointConflict { id: id.to_string() });
            }
            validate_verification_against_goal(&before, verification, pinned_workdir)?;
            let payload_json = serde_json::to_string(verification)?;
            if payload_json.len() > MAX_VERIFICATION_PAYLOAD_BYTES {
                return Err(GoalStoreError::InvalidInput(format!(
                    "verification artifact exceeds {MAX_VERIFICATION_PAYLOAD_BYTES} bytes"
                )));
            }
            let payload_sha256 = hex_digest(payload_json.as_bytes());
            let mut artifact = GoalVerificationArtifact {
                sequence: 0,
                verification_id: format!("verification-{}", Uuid::now_v7()),
                owner: owner.to_string(),
                goal_id: id.to_string(),
                recorded_at: occurred_at,
                worker_id: Some(worker_id.to_string()),
                verification: verification.clone(),
                payload_sha256,
            };
            transaction.execute(
                "INSERT INTO goal_verifications (verification_id, owner, goal_id, recorded_at_ms, \
             worker_id, payload_json, payload_sha256) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    artifact.verification_id,
                    artifact.owner,
                    artifact.goal_id,
                    artifact.recorded_at.timestamp_millis(),
                    artifact.worker_id,
                    payload_json,
                    artifact.payload_sha256,
                ],
            )?;
            artifact.sequence = u64::try_from(transaction.last_insert_rowid()).map_err(|_| {
                GoalStoreError::CorruptData(
                    "verification sequence is outside supported range".into(),
                )
            })?;
            let mut current = before;
            for result in &verification.results {
                if result.status == crate::CriterionStatus::Satisfied
                    && current
                        .acceptance_criteria
                        .get(result.criterion_index)
                        .is_some_and(|criterion| criterion.satisfied_at.is_none())
                {
                    let index = result.criterion_index;
                    let total = current.acceptance_criteria.len();
                    let (next, _) = mutate_in_transaction(
                        &transaction,
                        &current,
                        GoalEventKind::CriterionSatisfied,
                        "satisfy a criterion on",
                        occurred_at,
                        |_before, after, effective_at, _lease_at| {
                            let Some(criterion) = after.acceptance_criteria.get_mut(index) else {
                                return Err(GoalStoreError::InvalidInput(format!(
                                    "criterion index {index} is out of range for {total} criteria"
                                )));
                            };
                            criterion.satisfied_at = Some(effective_at);
                            Ok((Some(criterion.kind.clone()), Some(criterion.target.clone())))
                        },
                    )?;
                    current = next;
                }
            }
            let mut checkpoint = checkpoint.clone();
            checkpoint.last_verification_id = Some(artifact.verification_id.clone());
            checkpoint.goal_revision = current.revision;
            let (checkpoint, event) = record_pursuit_checkpoint_in_transaction(
                &transaction,
                &current,
                &checkpoint,
                "acceptance.verify",
                detail,
                occurred_at,
            )?;
            transaction.commit()?;
            Ok((artifact, checkpoint, event))
        })
    }

    fn verifications(&self, owner: &str, id: &str) -> Result<Vec<GoalVerificationArtifact>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        self.read(|connection| {
            let exists: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM goals WHERE owner = ?1 AND id = ?2)",
                params![owner, id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(GoalStoreError::NotFound { id: id.to_string() });
            }
            let mut statement = connection.prepare(
                "SELECT sequence, verification_id, owner, goal_id, recorded_at_ms, worker_id, \
             payload_json, payload_sha256 FROM (SELECT sequence, verification_id, owner, goal_id, \
             recorded_at_ms, worker_id, payload_json, payload_sha256 FROM goal_verifications \
             WHERE owner = ?1 AND goal_id = ?2 ORDER BY sequence DESC LIMIT ?3) \
             ORDER BY sequence ASC",
            )?;
            let rows = statement.query_map(
                params![owner, id, VERIFICATION_ARTIFACT_PAGE],
                row_to_verification,
            )?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(GoalStoreError::from)
        })
    }

    fn events(&self, owner: &str, id: &str) -> Result<Vec<GoalEvent>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        self.read(|connection| {
            let exists: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM goals WHERE owner = ?1 AND id = ?2)",
                params![owner, id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(GoalStoreError::NotFound { id: id.to_string() });
            }
            let mut statement = connection.prepare(
                "SELECT sequence, event_id, owner, goal_id, revision, occurred_at_ms, kind, \
             from_status, to_status, stage, detail FROM goal_events \
             WHERE owner = ?1 AND goal_id = ?2 ORDER BY revision ASC",
            )?;
            let rows = statement.query_map(params![owner, id], row_to_event)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(GoalStoreError::from)
        })
    }

    fn pursuit_checkpoint(&self, owner: &str, id: &str) -> Result<Option<GoalPursuitCheckpoint>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        self.read(|connection| {
            let exists: bool = connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM goals WHERE owner = ?1 AND id = ?2)",
                params![owner, id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(GoalStoreError::NotFound { id: id.to_string() });
            }
            connection
                .query_row(
                    "SELECT owner, goal_id, checkpoint_revision, claim_generation, updated_at_ms, \
                 payload_json, payload_sha256 FROM goal_pursuit_checkpoints \
                 WHERE owner = ?1 AND goal_id = ?2",
                    params![owner, id],
                    row_to_pursuit_checkpoint,
                )
                .optional()
                .map_err(GoalStoreError::from)
        })
    }

    fn record_quota_handoff(
        &self,
        owner: &str,
        id: &str,
        event: &GoalQuotaEvent,
        at: DateTime<Utc>,
    ) -> Result<Option<crate::GoalContinuityState>> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        event.validate()?;
        let at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            let Some(state) = state_for_event(&before, event)? else {
                return Ok(None);
            };
            let persisted = state.clone();
            let (after, _) = mutate_in_transaction(
                &transaction,
                &before,
                GoalEventKind::Progress,
                "record quota handoff",
                at,
                move |_before, after, _effective_at, _lease_at| {
                    after.continuity_state = Some(persisted);
                    Ok((
                        Some("quota_handoff".into()),
                        Some(format!("quota event {}", event.event_id)),
                    ))
                },
            )?;
            transaction.commit()?;
            Ok(after.continuity_state)
        })
    }

    fn record_continuity_signal(
        &self,
        owner: &str,
        id: &str,
        signal: &GoalContinuitySignal,
        at: DateTime<Utc>,
    ) -> Result<GoalContinuitySignalResult> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        signal.validate()?;
        let at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            if before.status != GoalStatus::InProgress {
                return Err(GoalStoreError::InvalidStatus {
                    id: id.to_string(),
                    operation: "record continuity signal for",
                    status: before.status,
                });
            }
            let state = before.continuity_state.as_ref().ok_or_else(|| {
                GoalStoreError::InvalidInput("goal has no visible continuity state".into())
            })?;
            let (next, persisted_signal, changed) = with_ready_signal(state, signal)?;
            if !changed {
                return Ok(GoalContinuitySignalResult {
                    goal_id: id.to_string(),
                    changed: false,
                    signal: persisted_signal,
                    state: next,
                });
            }
            let persisted = next.clone();
            let signal_detail = match &persisted_signal.review_check {
                Some(review) => format!(
                    "{} recorded for {}#{} observation {}",
                    match persisted_signal.kind {
                        crate::GoalContinuitySignalKind::ReviewChecksPassed => {
                            "review checks passed"
                        }
                        crate::GoalContinuitySignalKind::ReviewChecksFailed => {
                            "review checks failed"
                        }
                        crate::GoalContinuitySignalKind::QuotaReset => unreachable!(),
                    },
                    review.repository,
                    review.pull_request,
                    review.observation_id
                ),
                None => "quota reset signal recorded".into(),
            };
            let (after, _) = mutate_in_transaction(
                &transaction,
                &before,
                GoalEventKind::Progress,
                "record continuity signal for",
                at,
                move |_before, after, _effective_at, _lease_at| {
                    after.continuity_state = Some(persisted);
                    Ok((Some("continuity_signal".into()), Some(signal_detail)))
                },
            )?;
            transaction.commit()?;
            Ok(GoalContinuitySignalResult {
                goal_id: id.to_string(),
                changed: true,
                signal: persisted_signal,
                state: after.continuity_state.ok_or_else(|| {
                    GoalStoreError::CorruptData("continuity signal state disappeared".into())
                })?,
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_pursuit_checkpoint(
        &self,
        owner: &str,
        id: &str,
        worker_id: &str,
        checkpoint: &GoalPursuitCheckpoint,
        stage: &str,
        detail: &str,
        at: DateTime<Utc>,
    ) -> Result<(GoalPursuitCheckpoint, GoalEvent)> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        validate_worker(worker_id)?;
        validate_stage(stage)?;
        validate_detail(detail)?;
        checkpoint.validate()?;
        if checkpoint.owner != owner
            || checkpoint.goal_id != id
            || checkpoint.worker_id != worker_id
        {
            return Err(GoalStoreError::InvalidInput(
                "pursuit checkpoint identity does not match the write scope".into(),
            ));
        }
        let occurred_at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            let result = record_pursuit_checkpoint_in_transaction(
                &transaction,
                &before,
                checkpoint,
                stage,
                detail,
                occurred_at,
            )?;
            transaction.commit()?;
            Ok(result)
        })
    }

    fn start(&self, owner: &str, id: &str, at: DateTime<Utc>) -> Result<GoalRecord> {
        self.mutate(
            owner,
            id,
            GoalEventKind::Started,
            "start",
            at,
            |before, after, effective_at, _lease_at| {
                ensure_transition(before, GoalStatus::InProgress, "start")?;
                after.status = GoalStatus::InProgress;
                if after.started_at.is_none() {
                    after.started_at = Some(effective_at);
                }
                Ok((None, None))
            },
        )
        .map(|(record, _)| record)
    }

    fn progress(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        stage: &str,
        detail: &str,
        at: DateTime<Utc>,
    ) -> Result<GoalEvent> {
        validate_optional_worker(worker_id)?;
        validate_stage(stage)?;
        validate_detail(detail)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Progress,
            "record progress on",
            at,
            |before, _after, _effective_at, lease_at| {
                if before.status != GoalStatus::InProgress {
                    return Err(GoalStoreError::InvalidStatus {
                        id: before.id.clone(),
                        operation: "record progress on",
                        status: before.status,
                    });
                }
                ensure_lease_holder(before, worker_id, lease_at)?;
                Ok((Some(stage.to_string()), Some(detail.to_string())))
            },
        )
        .map(|(_, event)| event)
    }

    fn pause(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        reason: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_optional_worker(worker_id)?;
        validate_optional_reason("pause reason", reason)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Paused,
            "pause",
            at,
            |before, after, _effective_at, lease_at| {
                ensure_transition(before, GoalStatus::Paused, "pause")?;
                ensure_lease_holder(before, worker_id, lease_at)?;
                after.status = GoalStatus::Paused;
                // Pausing releases the lease: a paused goal is never leased.
                clear_lease(after);
                if let Some(reason) = reason {
                    after.pause_reason = Some(reason.to_string());
                }
                Ok((None, reason.map(str::to_string)))
            },
        )
        .map(|(record, _)| record)
    }

    fn resume(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_optional_worker(worker_id)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Resumed,
            "resume",
            at,
            |before, after, _effective_at, lease_at| {
                ensure_transition(before, GoalStatus::InProgress, "resume")?;
                ensure_lease_holder(before, worker_id, lease_at)?;
                after.status = GoalStatus::InProgress;
                // Pause already released the lease; clear any stale fields left
                // by older data so a resumed goal is unambiguously unleased.
                clear_lease(after);
                Ok((None, None))
            },
        )
        .map(|(record, _)| record)
    }

    fn done(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        summary: Option<&str>,
        waive_reason: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_owner(owner)?;
        validate_goal_id(id)?;
        validate_optional_worker(worker_id)?;
        validate_optional_reason("completion summary", summary)?;
        validate_optional_reason("waive reason", waive_reason)?;
        let occurred_at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let before = get_in_transaction(&transaction, owner, id)?
                .ok_or_else(|| GoalStoreError::NotFound { id: id.to_string() })?;
            ensure_substantive_acceptance_criteria(&before.acceptance_criteria)?;
            ensure_transition(&before, GoalStatus::Completed, "complete")?;
            // Lease evaluation uses the caller's unclamped time so a prior future-dated
            // mutation cannot false-expire an active lease via the monotonic clamp.
            ensure_lease_holder(&before, worker_id, occurred_at)?;
            let verified = verifier_satisfied_indices(&transaction, owner, id)?;
            // Completion requires durable independent verifier evidence per criterion,
            // not bare self-asserted satisfy_criterion alone. Waiver covers the rest
            // without forging satisfied_at.
            let unresolved: Vec<String> = before
                .acceptance_criteria
                .iter()
                .enumerate()
                .filter(|(index, _)| !verified.contains(index))
                .map(|(index, criterion)| format!("{index}:{}", criterion.kind))
                .collect();
            let mut base = before;
            if !unresolved.is_empty() {
                let Some(reason) = waive_reason else {
                    return Err(GoalStoreError::CriteriaUnsatisfied {
                        id: id.to_string(),
                        remaining: unresolved.len(),
                    });
                };
                let detail = format!("waived [{}]: {reason}", unresolved.join(", "));
                let (waived, _event) = mutate_in_transaction(
                    &transaction,
                    &base,
                    GoalEventKind::CriteriaWaived,
                    "waive acceptance criteria on",
                    occurred_at,
                    |_before, _after, _effective_at, _lease_at| {
                        Ok((Some("waive".into()), Some(detail)))
                    },
                )?;
                base = waived;
            }
            let (after, _event) = mutate_in_transaction(
                &transaction,
                &base,
                GoalEventKind::Completed,
                "complete",
                occurred_at,
                |before, after, effective_at, _lease_at| {
                    ensure_transition(before, GoalStatus::Completed, "complete")?;
                    after.status = GoalStatus::Completed;
                    after.finished_at = Some(effective_at);
                    // Terminal states release the lease.
                    clear_lease(after);
                    if let Some(summary) = summary {
                        after.completion_summary = Some(summary.to_string());
                    }
                    Ok((None, summary.map(str::to_string)))
                },
            )?;
            transaction.commit()?;
            Ok(after)
        })
    }

    fn fail(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        reason: &str,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_optional_worker(worker_id)?;
        validate_optional_reason("failure reason", Some(reason))?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Failed,
            "fail",
            at,
            |before, after, effective_at, lease_at| {
                ensure_transition(before, GoalStatus::Failed, "fail")?;
                ensure_lease_holder(before, worker_id, lease_at)?;
                after.status = GoalStatus::Failed;
                after.finished_at = Some(effective_at);
                // Terminal states release the lease.
                clear_lease(after);
                after.failure_reason = Some(reason.to_string());
                Ok((None, Some(reason.to_string())))
            },
        )
        .map(|(record, _)| record)
    }

    fn cancel(
        &self,
        owner: &str,
        id: &str,
        worker_id: Option<&str>,
        reason: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<GoalRecord> {
        validate_optional_worker(worker_id)?;
        validate_optional_reason("cancel reason", reason)?;
        self.mutate(
            owner,
            id,
            GoalEventKind::Cancelled,
            "cancel",
            at,
            |before, after, effective_at, lease_at| {
                ensure_transition(before, GoalStatus::Cancelled, "cancel")?;
                ensure_lease_holder(before, worker_id, lease_at)?;
                after.status = GoalStatus::Cancelled;
                after.finished_at = Some(effective_at);
                // Terminal states release the lease.
                clear_lease(after);
                if let Some(reason) = reason {
                    after.cancel_reason = Some(reason.to_string());
                }
                Ok((None, reason.map(str::to_string)))
            },
        )
        .map(|(record, _)| record)
    }

    fn queue_takeover_approval(
        &self,
        owner: &str,
        request: &TakeoverApprovalRequest,
        at: DateTime<Utc>,
    ) -> Result<TakeoverApproval> {
        validate_owner(owner)?;
        request.validate()?;
        request.validate_live_workdir()?;
        if request.goal_revision > i64::MAX as u64 {
            return Err(GoalStoreError::CorruptData(
                "takeover goal revision is outside SQLite range".into(),
            ));
        }
        let plan_snapshot_json = serde_json::to_string(&request.plan_snapshot)?;
        if plan_snapshot_json.len() > MAX_PLAN_SNAPSHOT_BYTES {
            return Err(GoalStoreError::InvalidInput(
                "takeover plan snapshot exceeds the bounded size".into(),
            ));
        }
        let snapshot_digest = hex_digest(request.snapshot_payload()?.as_bytes());
        let at = normalize_timestamp(at)?;
        let timeout_secs = i64::try_from(request.timeout.as_secs())
            .map_err(|_| GoalStoreError::InvalidInput("takeover timeout is out of range".into()))?;
        let approval_id = format!("continuity-{}", Uuid::now_v7());
        self.write(|transaction| {
            let goal =
                get_in_transaction(&transaction, owner, &request.goal_id)?.ok_or_else(|| {
                    GoalStoreError::NotFound {
                        id: request.goal_id.clone(),
                    }
                })?;
            validate_takeover_request(request, &goal)?;
            validate_upstream_continuity_evidence(&transaction, owner, request)?;
            transaction.execute(
                "INSERT INTO goal_takeover_approvals (approval_id, owner, goal_id, step_id, \
             step_kind, quota_event_id, snapshot_digest, target_profile, target_provider, \
             target_protocol, target_harness, target_model, workdir, sandbox, timeout_seconds, \
             goal_revision, plan_snapshot_json, upstream_approval_id, upstream_run_id, \
             upstream_run_status, status, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
             ?17, ?18, ?19, ?20, 'pending', ?21, ?21) \
             ON CONFLICT(owner, snapshot_digest) DO NOTHING",
                params![
                    approval_id,
                    owner,
                    request.goal_id,
                    request.step_id,
                    request.step_kind,
                    request.quota_event_id,
                    snapshot_digest,
                    request.target.profile,
                    request.target.provider,
                    request.target.protocol,
                    request.target.harness,
                    request.target.model,
                    request.workdir.to_str().ok_or_else(|| {
                        GoalStoreError::InvalidInput("takeover workdir must be valid UTF-8".into())
                    })?,
                    request.sandbox.as_str(),
                    timeout_secs,
                    counter_to_i64(request.goal_revision, "takeover goal revision")?,
                    plan_snapshot_json,
                    request.upstream_approval_id,
                    request.upstream_run_id,
                    request.upstream_run_status.map(TakeoverRunStatus::as_str),
                    at.timestamp_millis(),
                ],
            )?;
            let approval = select_takeover_approval(&transaction, owner, &snapshot_digest)?;
            transaction.commit()?;
            Ok(approval)
        })
    }

    fn decide_takeover_approval(
        &self,
        owner: &str,
        approval_id: &str,
        decision: TakeoverDecision,
        decided_by: &str,
        reason: Option<&str>,
        at: DateTime<Utc>,
    ) -> Result<TakeoverApproval> {
        validate_owner(owner)?;
        validate_goal_id(approval_id)?;
        validate_worker(decided_by)?;
        validate_optional_reason("takeover decision reason", reason)?;
        let at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let before = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            if before.status != TakeoverApprovalStatus::Pending {
                return Err(GoalStoreError::TakeoverApprovalAlreadyDecided {
                    id: approval_id.to_string(),
                });
            }
            let next_status = match decision {
                TakeoverDecision::Approve => TakeoverApprovalStatus::Approved,
                TakeoverDecision::Reject => TakeoverApprovalStatus::Rejected,
            };
            let changed = transaction.execute(
                "UPDATE goal_takeover_approvals SET status = ?1, decided_by = ?2, \
             decision_reason = ?3, decided_at_ms = ?4, updated_at_ms = ?4 \
             WHERE owner = ?5 AND approval_id = ?6 AND status = 'pending'",
                params![
                    next_status.as_str(),
                    decided_by,
                    reason,
                    at.timestamp_millis(),
                    owner,
                    approval_id,
                ],
            )?;
            if changed != 1 {
                return Err(GoalStoreError::TakeoverApprovalAlreadyDecided {
                    id: approval_id.to_string(),
                });
            }
            let after = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            transaction.commit()?;
            Ok(after)
        })
    }

    fn consume_takeover_approval(
        &self,
        owner: &str,
        approval_id: &str,
        at: DateTime<Utc>,
    ) -> Result<TakeoverApproval> {
        validate_owner(owner)?;
        validate_goal_id(approval_id)?;
        let occurred_at = normalize_timestamp(at)?;
        self.write(|transaction| {
            let approval = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            if approval.status != TakeoverApprovalStatus::Approved {
                return Err(GoalStoreError::TakeoverApprovalNotExecutable {
                    id: approval_id.to_string(),
                    status: approval.status,
                });
            }
            let goal =
                get_in_transaction(&transaction, owner, &approval.goal_id)?.ok_or_else(|| {
                    GoalStoreError::NotFound {
                        id: approval.goal_id.clone(),
                    }
                })?;
            validate_takeover_boundary(&approval, &goal)?;
            validate_upstream_approval_record(&transaction, owner, &approval)?;
            let (after, _event) = mutate_in_transaction(
                &transaction,
                &goal,
                GoalEventKind::Progress,
                "consume takeover approval for",
                occurred_at,
                |before, after, _effective_at, _lease_at| {
                    if before.status != GoalStatus::InProgress {
                        return Err(GoalStoreError::InvalidStatus {
                            id: before.id.clone(),
                            operation: "consume takeover approval for",
                            status: before.status,
                        });
                    }
                    let Some(state) = before.continuity_state.as_ref() else {
                        return Err(GoalStoreError::TakeoverBoundaryChanged {
                            id: approval_id.to_string(),
                        });
                    };
                    if ready_approval_target(state, &approval.step_id, &approval.step_kind)
                        .is_none()
                    {
                        return Err(GoalStoreError::TakeoverBoundaryChanged {
                            id: approval_id.to_string(),
                        });
                    }
                    after.continuity_state = Some(with_step_status(
                        state,
                        &approval.step_id,
                        GoalContinuityStepStatus::InFlight,
                    )?);
                    Ok((
                        Some("takeover.consume".into()),
                        Some(format!("approval {approval_id} consumed")),
                    ))
                },
            )?;
            let _ = after;
            let changed = transaction.execute(
                "UPDATE goal_takeover_approvals SET status = 'in_flight', updated_at_ms = ?1 \
             WHERE owner = ?2 AND approval_id = ?3 AND status = 'approved'",
                params![occurred_at.timestamp_millis(), owner, approval_id],
            )?;
            if changed != 1 {
                return Err(GoalStoreError::TakeoverApprovalNotExecutable {
                    id: approval_id.to_string(),
                    status: approval.status,
                });
            }
            let consumed = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            transaction.commit()?;
            Ok(consumed)
        })
    }

    fn finish_takeover_approval(
        &self,
        owner: &str,
        approval_id: &str,
        finish: &TakeoverFinish,
        at: DateTime<Utc>,
    ) -> Result<TakeoverApproval> {
        validate_owner(owner)?;
        validate_goal_id(approval_id)?;
        finish.validate()?;
        let occurred_at = normalize_timestamp(at)?;
        let next_status = finish.terminal_approval_status();
        let next_step_status = finish.terminal_step_status();
        self.write(|transaction| {
            let approval = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            if approval.status != TakeoverApprovalStatus::InFlight {
                return Err(GoalStoreError::TakeoverApprovalNotExecutable {
                    id: approval_id.to_string(),
                    status: approval.status,
                });
            }
            let goal =
                get_in_transaction(&transaction, owner, &approval.goal_id)?.ok_or_else(|| {
                    GoalStoreError::NotFound {
                        id: approval.goal_id.clone(),
                    }
                })?;
            let (_, _event) = mutate_in_transaction(
                &transaction,
                &goal,
                GoalEventKind::Progress,
                "finish takeover approval for",
                occurred_at,
                |before, after, _effective_at, _lease_at| {
                    let Some(state) = before.continuity_state.as_ref() else {
                        return Err(GoalStoreError::TakeoverBoundaryChanged {
                            id: approval_id.to_string(),
                        });
                    };
                    if !state.handoff_plan.steps.iter().any(|step| {
                        step.id == approval.step_id
                            && step.status == GoalContinuityStepStatus::InFlight
                    }) {
                        return Err(GoalStoreError::TakeoverBoundaryChanged {
                            id: approval_id.to_string(),
                        });
                    }
                    let stale_repair =
                        approval.step_id == "repair_failed_review"
                            && next_step_status == GoalContinuityStepStatus::Done
                            && state.ready_signals.iter().rev().find(|signal| {
                                signal.kind == crate::GoalContinuitySignalKind::ReviewChecksFailed
                            }) != approval.plan_snapshot.ready_signals.iter().rev().find(
                                |signal| {
                                    signal.kind
                                        == crate::GoalContinuitySignalKind::ReviewChecksFailed
                                },
                            );
                    after.continuity_state = Some(with_step_status(
                        state,
                        &approval.step_id,
                        if stale_repair {
                            GoalContinuityStepStatus::Ready
                        } else {
                            next_step_status
                        },
                    )?);
                    Ok((Some("takeover.finish".into()), Some(finish.detail.clone())))
                },
            )?;
            let blocker = if !finish.run_status.is_success() {
                Some(&finish.detail)
            } else {
                None
            };
            let changed = transaction.execute(
                "UPDATE goal_takeover_approvals SET status = ?1, run_id = ?2, run_status = ?3, \
             blocker_reason = ?4, updated_at_ms = ?5 \
             WHERE owner = ?6 AND approval_id = ?7 AND status = 'in_flight'",
                params![
                    next_status.as_str(),
                    finish.run_id,
                    finish.run_status.as_str(),
                    blocker,
                    occurred_at.timestamp_millis(),
                    owner,
                    approval_id,
                ],
            )?;
            if changed != 1 {
                return Err(GoalStoreError::TakeoverApprovalNotExecutable {
                    id: approval_id.to_string(),
                    status: approval.status,
                });
            }
            let settled = select_takeover_approval_by_id(&transaction, owner, approval_id)?
                .ok_or_else(|| GoalStoreError::TakeoverApprovalNotFound {
                    id: approval_id.to_string(),
                })?;
            transaction.commit()?;
            Ok(settled)
        })
    }

    fn get_takeover_approval(
        &self,
        owner: &str,
        approval_id: &str,
    ) -> Result<Option<TakeoverApproval>> {
        validate_owner(owner)?;
        validate_goal_id(approval_id)?;
        self.read(|connection| select_takeover_approval_by_id(connection, owner, approval_id))
    }

    fn list_takeover_approvals(
        &self,
        owner: &str,
        goal_id: Option<&str>,
    ) -> Result<Vec<TakeoverApproval>> {
        validate_owner(owner)?;
        if let Some(goal_id) = goal_id {
            validate_goal_id(goal_id)?;
        }
        self.read(|connection| list_takeover_approvals_in_connection(connection, owner, goal_id))
    }
}

fn list_takeover_approvals_in_connection(
    connection: &Connection,
    owner: &str,
    goal_id: Option<&str>,
) -> Result<Vec<TakeoverApproval>> {
    let sql = format!("SELECT {TAKEOVER_COLUMNS} FROM goal_takeover_approvals");
    let mut statement = if let Some(goal_id) = goal_id {
        let mut statement = connection.prepare(&format!(
            "{sql} WHERE owner = ?1 AND goal_id = ?2 ORDER BY created_at_ms ASC, approval_id ASC"
        ))?;
        let rows = statement.query_map(params![owner, goal_id], row_to_takeover_approval)?;
        return rows
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(GoalStoreError::from);
    } else {
        connection.prepare(&format!(
            "{sql} WHERE owner = ?1 ORDER BY created_at_ms ASC, approval_id ASC"
        ))?
    };
    let rows = statement.query_map(params![owner], row_to_takeover_approval)?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(GoalStoreError::from)
}

fn ensure_transition(
    record: &GoalRecord,
    target: GoalStatus,
    operation: &'static str,
) -> Result<()> {
    // Self-transitions are deliberately rejected: a second `start` on an
    // in_progress goal (double start) must fail, as must repeated terminal ops.
    let allowed = matches!(
        (record.status, target),
        (GoalStatus::Queued, GoalStatus::InProgress)
            | (GoalStatus::Queued, GoalStatus::Cancelled)
            | (GoalStatus::InProgress, GoalStatus::Completed)
            | (GoalStatus::InProgress, GoalStatus::Failed)
            | (GoalStatus::InProgress, GoalStatus::Paused)
            | (GoalStatus::InProgress, GoalStatus::Cancelled)
            | (GoalStatus::Paused, GoalStatus::InProgress)
            | (GoalStatus::Paused, GoalStatus::Cancelled)
    );
    if allowed {
        Ok(())
    } else {
        Err(GoalStoreError::InvalidStatus {
            id: record.id.clone(),
            operation,
            status: record.status,
        })
    }
}

fn get_in_connection(connection: &Connection, owner: &str, id: &str) -> Result<Option<GoalRecord>> {
    let sql = format!("SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?1 AND id = ?2");
    connection
        .query_row(&sql, params![owner, id], row_to_record)
        .optional()
        .map_err(GoalStoreError::from)
}

fn get_in_transaction(
    transaction: &Transaction<'_>,
    owner: &str,
    id: &str,
) -> Result<Option<GoalRecord>> {
    let sql = format!("SELECT {GOAL_COLUMNS} FROM goals WHERE owner = ?1 AND id = ?2");
    transaction
        .query_row(&sql, params![owner, id], row_to_record)
        .optional()
        .map_err(GoalStoreError::from)
}

fn record_pursuit_checkpoint_in_transaction(
    transaction: &Transaction<'_>,
    before: &GoalRecord,
    checkpoint: &GoalPursuitCheckpoint,
    stage: &str,
    detail: &str,
    occurred_at: DateTime<Utc>,
) -> Result<(GoalPursuitCheckpoint, GoalEvent)> {
    if before.status != GoalStatus::InProgress {
        return Err(GoalStoreError::InvalidStatus {
            id: before.id.clone(),
            operation: "record pursuit checkpoint for",
            status: before.status,
        });
    }
    ensure_lease_holder(before, Some(&checkpoint.worker_id), occurred_at)?;
    if !before.lease_active(occurred_at) {
        return Err(GoalStoreError::LeaseExpired {
            id: before.id.clone(),
        });
    }
    if checkpoint.goal_revision != before.revision
        || checkpoint.claim_generation != before.claim_generation
    {
        return Err(GoalStoreError::CheckpointConflict {
            id: before.id.clone(),
        });
    }
    let existing = transaction
        .query_row(
            "SELECT owner, goal_id, checkpoint_revision, claim_generation, updated_at_ms, \
             payload_json, payload_sha256 FROM goal_pursuit_checkpoints \
             WHERE owner = ?1 AND goal_id = ?2",
            params![before.owner, before.id],
            row_to_pursuit_checkpoint,
        )
        .optional()?;
    let next_revision = match existing {
        None if checkpoint.checkpoint_revision == 0 => 1,
        Some(existing) if existing.checkpoint_revision == checkpoint.checkpoint_revision => {
            existing.checkpoint_revision.checked_add(1).ok_or_else(|| {
                GoalStoreError::CorruptData("pursuit checkpoint revision overflow".into())
            })?
        }
        None | Some(_) => {
            return Err(GoalStoreError::CheckpointConflict {
                id: before.id.clone(),
            });
        }
    };
    let (event_kind, operation) = match checkpoint.status {
        PursuitCheckpointStatus::Running => {
            (GoalEventKind::Progress, "record pursuit checkpoint for")
        }
        PursuitCheckpointStatus::Paused => (GoalEventKind::Paused, "pause pursuit for"),
        PursuitCheckpointStatus::Achieved => (GoalEventKind::Completed, "complete pursuit for"),
    };
    let (after, event) = mutate_in_transaction(
        transaction,
        before,
        event_kind,
        operation,
        occurred_at,
        |before, after, effective_at, _lease_at| {
            match checkpoint.status {
                PursuitCheckpointStatus::Running => {}
                PursuitCheckpointStatus::Paused => {
                    ensure_transition(before, GoalStatus::Paused, "pause")?;
                    after.status = GoalStatus::Paused;
                    clear_lease(after);
                    after.pause_reason = Some(detail.to_string());
                }
                PursuitCheckpointStatus::Achieved => {
                    ensure_transition(before, GoalStatus::Completed, "complete")?;
                    ensure_substantive_acceptance_criteria(&before.acceptance_criteria)?;
                    let verified =
                        verifier_satisfied_indices(transaction, &before.owner, &before.id)?;
                    let remaining = before
                        .acceptance_criteria
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !verified.contains(index))
                        .count();
                    if remaining > 0 {
                        return Err(GoalStoreError::CriteriaUnsatisfied {
                            id: before.id.clone(),
                            remaining,
                        });
                    }
                    after.status = GoalStatus::Completed;
                    after.finished_at = Some(effective_at);
                    clear_lease(after);
                    after.completion_summary = Some(detail.to_string());
                }
            }
            Ok((Some(stage.to_string()), Some(detail.to_string())))
        },
    )?;
    let mut next = checkpoint.clone();
    next.checkpoint_revision = next_revision;
    next.goal_revision = after.revision;
    next.updated_at = event.occurred_at;
    let payload_json = serde_json::to_string(&next)?;
    let payload_sha256 = hex_digest(payload_json.as_bytes());
    transaction.execute(
        "INSERT INTO goal_pursuit_checkpoints (owner, goal_id, checkpoint_revision, \
         claim_generation, updated_at_ms, payload_json, payload_sha256) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(owner, goal_id) DO UPDATE SET \
         checkpoint_revision = excluded.checkpoint_revision, \
         claim_generation = excluded.claim_generation, updated_at_ms = excluded.updated_at_ms, \
         payload_json = excluded.payload_json, payload_sha256 = excluded.payload_sha256",
        params![
            before.owner,
            before.id,
            counter_to_i64(next.checkpoint_revision, "checkpoint revision")?,
            counter_to_i64(next.claim_generation, "claim generation")?,
            next.updated_at.timestamp_millis(),
            payload_json,
            payload_sha256,
        ],
    )?;
    Ok((next, event))
}

fn update_snapshot(
    transaction: &Transaction<'_>,
    before: &GoalRecord,
    after: &GoalRecord,
) -> Result<()> {
    let acceptance_json = serde_json::to_string(&after.acceptance_criteria)?;
    let continuity_policy_json = after
        .continuity_policy
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let continuity_state_json = after
        .continuity_state
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let changed = transaction.execute(
        "UPDATE goals SET status = ?1, started_at_ms = ?2, updated_at_ms = ?3, \
         finished_at_ms = ?4, revision = ?5, completion_summary = ?6, failure_reason = ?7, \
         pause_reason = ?8, cancel_reason = ?9, acceptance_json = ?10, claimed_by = ?11, \
         claim_expires_at_ms = ?12, claim_generation = ?13, continuity_policy_json = ?14, \
         continuity_state_json = ?15 WHERE owner = ?16 AND id = ?17 AND revision = ?18",
        params![
            after.status.as_str(),
            after.started_at.map(|value| value.timestamp_millis()),
            after.updated_at.timestamp_millis(),
            after.finished_at.map(|value| value.timestamp_millis()),
            counter_to_i64(after.revision, "revision")?,
            after.completion_summary,
            after.failure_reason,
            after.pause_reason,
            after.cancel_reason,
            acceptance_json,
            after.claimed_by,
            after.claim_expires_at.map(|value| value.timestamp_millis()),
            counter_to_i64(after.claim_generation, "claim generation")?,
            continuity_policy_json,
            continuity_state_json,
            after.owner,
            after.id,
            counter_to_i64(before.revision, "revision")?,
        ],
    )?;
    if changed != 1 {
        return Err(GoalStoreError::CorruptData(
            "goal snapshot changed unexpectedly inside write transaction".into(),
        ));
    }
    Ok(())
}

fn insert_event(
    transaction: &Transaction<'_>,
    record: &GoalRecord,
    kind: GoalEventKind,
    from_status: Option<GoalStatus>,
    occurred_at: DateTime<Utc>,
    stage: Option<&str>,
    detail: Option<&str>,
) -> Result<GoalEvent> {
    let event_id = Uuid::now_v7().to_string();
    transaction.execute(
        "INSERT INTO goal_events (event_id, owner, goal_id, revision, occurred_at_ms, kind, \
         from_status, to_status, stage, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            event_id,
            record.owner,
            record.id,
            counter_to_i64(record.revision, "revision")?,
            occurred_at.timestamp_millis(),
            kind.as_str(),
            from_status.map(GoalStatus::as_str),
            record.status.as_str(),
            stage,
            detail,
        ],
    )?;
    let sequence = u64::try_from(transaction.last_insert_rowid())
        .map_err(|_| GoalStoreError::CorruptData("invalid goal event sequence".into()))?;
    Ok(GoalEvent {
        sequence,
        event_id,
        owner: record.owner.clone(),
        goal_id: record.id.clone(),
        revision: record.revision,
        occurred_at,
        kind,
        from_status,
        to_status: record.status,
        stage: stage.map(str::to_string),
        detail: detail.map(str::to_string),
    })
}

fn row_to_record(row: &Row<'_>) -> rusqlite::Result<GoalRecord> {
    let acceptance_json: String = row.get(7)?;
    let acceptance_criteria: Vec<AcceptanceCriterion> = serde_json::from_str(&acceptance_json)
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(7, Type::Text, Box::new(error))
        })?;
    let priority_raw: i64 = row.get(5)?;
    let priority = u8::try_from(priority_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, Type::Integer, Box::new(error))
    })?;
    let continuity_policy: Option<GoalContinuityPolicy> = optional_json_column(row, 20)?;
    let continuity_state: Option<GoalContinuityState> = optional_json_column(row, 21)?;
    if let Some(policy) = &continuity_policy {
        policy.validate().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(20, Type::Text, Box::new(error))
        })?;
    }
    if let Some(state) = &continuity_state {
        state.validate().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(21, Type::Text, Box::new(error))
        })?;
    }
    Ok(GoalRecord {
        id: row.get(0)?,
        owner: row.get(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        status: enum_column(row, 4)?,
        priority,
        parent_goal_id: row.get(6)?,
        acceptance_criteria,
        continuity_policy,
        continuity_state,
        created_at: timestamp_column(row, 8)?,
        started_at: optional_timestamp_column(row, 9)?,
        updated_at: timestamp_column(row, 10)?,
        finished_at: optional_timestamp_column(row, 11)?,
        revision: counter_column(row, 12)?,
        completion_summary: row.get(13)?,
        failure_reason: row.get(14)?,
        pause_reason: row.get(15)?,
        cancel_reason: row.get(16)?,
        claimed_by: row.get(17)?,
        claim_expires_at: optional_timestamp_column(row, 18)?,
        claim_generation: counter_column(row, 19)?,
    })
}

fn optional_json_column<T>(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<T>>
where
    T: serde::de::DeserializeOwned,
{
    row.get::<_, Option<String>>(index)?
        .map(|json| {
            serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
            })
        })
        .transpose()
}

fn row_to_event(row: &Row<'_>) -> rusqlite::Result<GoalEvent> {
    Ok(GoalEvent {
        sequence: counter_column(row, 0)?,
        event_id: row.get(1)?,
        owner: row.get(2)?,
        goal_id: row.get(3)?,
        revision: counter_column(row, 4)?,
        occurred_at: timestamp_column(row, 5)?,
        kind: enum_column(row, 6)?,
        from_status: optional_enum_column(row, 7)?,
        to_status: enum_column(row, 8)?,
        stage: row.get(9)?,
        detail: row.get(10)?,
    })
}

fn row_to_verification(row: &Row<'_>) -> rusqlite::Result<GoalVerificationArtifact> {
    let owner: String = row.get(2)?;
    let goal_id: String = row.get(3)?;
    let payload_json: String = row.get(6)?;
    let payload_sha256: String = row.get(7)?;
    if hex_digest(payload_json.as_bytes()) != payload_sha256 {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            7,
            Type::Text,
            "verification artifact digest mismatch".into(),
        ));
    }
    let verification =
        serde_json::from_str::<AcceptanceVerification>(&payload_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(error))
        })?;
    if verification.goal_id != goal_id {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            6,
            Type::Text,
            "verification payload goal id mismatch".into(),
        ));
    }
    Ok(GoalVerificationArtifact {
        sequence: counter_column(row, 0)?,
        verification_id: row.get(1)?,
        owner,
        goal_id,
        recorded_at: timestamp_column(row, 4)?,
        worker_id: row.get(5)?,
        verification,
        payload_sha256,
    })
}

fn row_to_pursuit_checkpoint(row: &Row<'_>) -> rusqlite::Result<GoalPursuitCheckpoint> {
    let owner: String = row.get(0)?;
    let goal_id: String = row.get(1)?;
    let checkpoint_revision = counter_column(row, 2)?;
    let claim_generation = counter_column(row, 3)?;
    let updated_at = timestamp_column(row, 4)?;
    let payload_json: String = row.get(5)?;
    let payload_sha256: String = row.get(6)?;
    if hex_digest(payload_json.as_bytes()) != payload_sha256 {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            6,
            Type::Text,
            "pursuit checkpoint digest mismatch".into(),
        ));
    }
    let checkpoint =
        serde_json::from_str::<GoalPursuitCheckpoint>(&payload_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(error))
        })?;
    if checkpoint.owner != owner
        || checkpoint.goal_id != goal_id
        || checkpoint.checkpoint_revision != checkpoint_revision
        || checkpoint.claim_generation != claim_generation
        || checkpoint.updated_at != updated_at
    {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            5,
            Type::Text,
            "pursuit checkpoint envelope mismatch".into(),
        ));
    }
    checkpoint.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(error))
    })?;
    Ok(checkpoint)
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

const TAKEOVER_COLUMNS: &str = "\
    approval_id, owner, goal_id, step_id, step_kind, quota_event_id, snapshot_digest, \
    target_profile, target_provider, target_protocol, target_harness, target_model, workdir, \
    sandbox, timeout_seconds, goal_revision, plan_snapshot_json, status, decided_by, \
    decision_reason, run_id, run_status, blocker_reason, created_at_ms, decided_at_ms, updated_at_ms, \
    upstream_approval_id, upstream_run_id, upstream_run_status";

fn select_takeover_approval_by_id(
    connection: &Connection,
    owner: &str,
    approval_id: &str,
) -> Result<Option<TakeoverApproval>> {
    let sql = format!(
        "SELECT {TAKEOVER_COLUMNS} FROM goal_takeover_approvals WHERE owner = ?1 AND approval_id = ?2"
    );
    connection
        .query_row(&sql, params![owner, approval_id], row_to_takeover_approval)
        .optional()
        .map_err(GoalStoreError::from)
}

fn select_takeover_approval(
    transaction: &Transaction<'_>,
    owner: &str,
    snapshot_digest: &str,
) -> Result<TakeoverApproval> {
    let sql = format!(
        "SELECT {TAKEOVER_COLUMNS} FROM goal_takeover_approvals \
         WHERE owner = ?1 AND snapshot_digest = ?2"
    );
    transaction
        .query_row(
            &sql,
            params![owner, snapshot_digest],
            row_to_takeover_approval,
        )
        .map_err(GoalStoreError::from)
}

fn row_to_takeover_approval(row: &Row<'_>) -> rusqlite::Result<TakeoverApproval> {
    let plan_snapshot_json: String = row.get(16)?;
    let plan_snapshot =
        serde_json::from_str::<GoalContinuityState>(&plan_snapshot_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(16, Type::Text, Box::new(error))
        })?;
    let run_status = optional_enum_string(row, 21)?
        .map(|value| TakeoverRunStatus::parse(&value))
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(21, Type::Text, Box::new(error))
        })?;
    let upstream_run_status = optional_enum_string(row, 28)?
        .map(|value| TakeoverRunStatus::parse(&value))
        .transpose()
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(28, Type::Text, Box::new(error))
        })?;
    let status_string: String = row.get(17)?;
    let status = TakeoverApprovalStatus::parse(&status_string).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(17, Type::Text, Box::new(error))
    })?;
    let sandbox_string: String = row.get(13)?;
    let sandbox = TakeoverSandbox::parse(&sandbox_string).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(13, Type::Text, Box::new(error))
    })?;
    let target = TakeoverBoundTarget {
        profile: row.get(7)?,
        provider: row.get(8)?,
        protocol: row.get(9)?,
        harness: row.get(10)?,
        model: row.get(11)?,
    };
    target.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(8, Type::Text, Box::new(error))
    })?;
    plan_snapshot.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(16, Type::Text, Box::new(error))
    })?;
    let workdir_string: String = row.get(12)?;
    let workdir = PathBuf::from(workdir_string);
    if !workdir.is_absolute() {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            12,
            Type::Text,
            "takeover workdir must be absolute".into(),
        ));
    }
    let timeout_secs: i64 = row.get(14)?;
    let timeout_secs = u64::try_from(timeout_secs).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(14, Type::Integer, Box::new(error))
    })?;
    let approval = TakeoverApproval {
        approval_id: row.get(0)?,
        owner: row.get(1)?,
        goal_id: row.get(2)?,
        step_id: row.get(3)?,
        step_kind: row.get(4)?,
        quota_event_id: row.get(5)?,
        snapshot_digest: row.get(6)?,
        target,
        workdir,
        sandbox,
        timeout_secs,
        goal_revision: counter_column(row, 15)?,
        plan_snapshot,
        upstream_approval_id: row.get(26)?,
        upstream_run_id: row.get(27)?,
        upstream_run_status,
        status,
        decided_by: row.get(18)?,
        decision_reason: row.get(19)?,
        run_id: row.get(20)?,
        run_status,
        blocker_reason: row.get(22)?,
        created_at: timestamp_column(row, 23)?,
        decided_at: optional_timestamp_column(row, 24)?,
        updated_at: timestamp_column(row, 25)?,
    };
    let request = TakeoverApprovalRequest {
        goal_id: approval.goal_id.clone(),
        step_id: approval.step_id.clone(),
        step_kind: approval.step_kind.clone(),
        quota_event_id: approval.quota_event_id.clone(),
        target: approval.target.clone(),
        workdir: approval.workdir.clone(),
        sandbox: approval.sandbox,
        timeout: Duration::from_secs(approval.timeout_secs),
        goal_revision: approval.goal_revision,
        plan_snapshot: approval.plan_snapshot.clone(),
        upstream_approval_id: approval.upstream_approval_id.clone(),
        upstream_run_id: approval.upstream_run_id.clone(),
        upstream_run_status: approval.upstream_run_status,
    };
    request.validate().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(16, Type::Text, Box::new(error))
    })?;
    let digest = request.snapshot_payload().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(error))
    })?;
    if hex_digest(digest.as_bytes()) != approval.snapshot_digest {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            6,
            Type::Text,
            "takeover approval snapshot digest mismatch".into(),
        ));
    }
    Ok(approval)
}

fn optional_enum_string(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    row.get::<_, Option<String>>(index)
}

fn validate_takeover_boundary(approval: &TakeoverApproval, goal: &GoalRecord) -> Result<()> {
    if goal.status != GoalStatus::InProgress {
        return Err(GoalStoreError::InvalidStatus {
            id: goal.id.clone(),
            operation: "consume takeover approval for",
            status: goal.status,
        });
    }
    let Some(state) = &goal.continuity_state else {
        return Err(GoalStoreError::TakeoverBoundaryChanged {
            id: approval.approval_id.clone(),
        });
    };
    if goal.revision != approval.goal_revision
        || state != &approval.plan_snapshot
        || state.quota_event_id != approval.quota_event_id
    {
        return Err(GoalStoreError::TakeoverBoundaryChanged {
            id: approval.approval_id.clone(),
        });
    }
    let Some(target) = ready_approval_target(state, &approval.step_id, &approval.step_kind) else {
        return Err(GoalStoreError::TakeoverBoundaryChanged {
            id: approval.approval_id.clone(),
        });
    };
    let bound = TakeoverBoundTarget::from_execution(target);
    if bound != approval.target {
        return Err(GoalStoreError::TakeoverBoundaryChanged {
            id: approval.approval_id.clone(),
        });
    }
    Ok(())
}

fn validate_takeover_request(request: &TakeoverApprovalRequest, goal: &GoalRecord) -> Result<()> {
    if goal.status != GoalStatus::InProgress {
        return Err(GoalStoreError::InvalidStatus {
            id: goal.id.clone(),
            operation: "queue takeover approval for",
            status: goal.status,
        });
    }
    let Some(state) = &goal.continuity_state else {
        return Err(GoalStoreError::InvalidInput(
            "goal has no visible continuity state".into(),
        ));
    };
    let Some(target) = ready_approval_target(state, &request.step_id, &request.step_kind) else {
        return Err(GoalStoreError::InvalidInput(
            "goal has no matching ready continuity step".into(),
        ));
    };
    let requires_approval = state
        .handoff_plan
        .steps
        .iter()
        .find(|step| step.id == request.step_id)
        .is_some_and(|step| step.requires_approval);
    if !requires_approval
        || goal.revision != request.goal_revision
        || state != &request.plan_snapshot
        || state.quota_event_id != request.quota_event_id
        || TakeoverBoundTarget::from_execution(target) != request.target
    {
        return Err(GoalStoreError::InvalidInput(
            "takeover approval request does not match the current ready step".into(),
        ));
    }
    Ok(())
}

fn validate_upstream_continuity_evidence(
    transaction: &Transaction<'_>,
    owner: &str,
    request: &TakeoverApprovalRequest,
) -> Result<()> {
    let Some(upstream_id) = request.upstream_approval_id.as_deref() else {
        return Ok(());
    };
    let upstream =
        select_takeover_approval_by_id(transaction, owner, upstream_id)?.ok_or_else(|| {
            GoalStoreError::InvalidInput("continuity predecessor approval was not found".into())
        })?;
    let expected_predecessor = match request.step_id.as_str() {
        "review_takeover" => ("takeover", "start_takeover"),
        "repair_failed_review" => ("review_takeover", "review_takeover_work"),
        "resume_primary"
            if request.plan_snapshot.wait_for_review_checks_before_resume
                && request.plan_snapshot.ready_signals.iter().any(|signal| {
                    signal.kind == crate::GoalContinuitySignalKind::ReviewChecksFailed
                }) =>
        {
            ("repair_failed_review", "repair_review_failure")
        }
        "resume_primary" if request.plan_snapshot.require_review_before_resume => {
            ("review_takeover", "review_takeover_work")
        }
        _ => {
            return Err(GoalStoreError::InvalidInput(
                "continuity approval carries unexpected predecessor evidence".into(),
            ));
        }
    };
    if upstream.goal_id != request.goal_id
        || upstream.quota_event_id != request.quota_event_id
        || upstream.step_id != expected_predecessor.0
        || upstream.step_kind != expected_predecessor.1
        || upstream.status != TakeoverApprovalStatus::Done
        || upstream.run_status != Some(TakeoverRunStatus::Success)
        || upstream.run_id != request.upstream_run_id
        || request.upstream_run_status != Some(TakeoverRunStatus::Success)
    {
        let message = match request.step_id.as_str() {
            "review_takeover" => {
                "review approval is not bound to the exact successful takeover run"
            }
            "repair_failed_review" => {
                "review repair approval is not bound to the exact successful review run"
            }
            "resume_primary" if expected_predecessor.0 == "repair_failed_review" => {
                "primary resume approval is not bound to the exact successful repair run"
            }
            "resume_primary" => {
                "primary resume approval is not bound to the exact successful review run"
            }
            _ => "continuity approval is not bound to its exact successful predecessor run",
        };
        return Err(GoalStoreError::InvalidInput(message.into()));
    }
    if expected_predecessor.0 == "repair_failed_review" {
        let request_failure = request
            .plan_snapshot
            .ready_signals
            .iter()
            .rev()
            .find(|signal| signal.kind == crate::GoalContinuitySignalKind::ReviewChecksFailed);
        let repaired_failure = upstream
            .plan_snapshot
            .ready_signals
            .iter()
            .rev()
            .find(|signal| signal.kind == crate::GoalContinuitySignalKind::ReviewChecksFailed);
        if request_failure != repaired_failure {
            return Err(GoalStoreError::InvalidInput(
                "primary resume is not bound to the repair for the latest review-check failure"
                    .into(),
            ));
        }
    }
    if matches!(
        request.step_id.as_str(),
        "resume_primary" | "repair_failed_review"
    ) {
        validate_upstream_approval_record(transaction, owner, &upstream).map_err(|_| {
            GoalStoreError::InvalidInput(
                "continuity approval is not bound to an intact reviewed takeover chain".into(),
            )
        })?;
    }
    Ok(())
}

fn validate_upstream_approval_record(
    transaction: &Transaction<'_>,
    owner: &str,
    approval: &TakeoverApproval,
) -> Result<()> {
    let request = TakeoverApprovalRequest {
        goal_id: approval.goal_id.clone(),
        step_id: approval.step_id.clone(),
        step_kind: approval.step_kind.clone(),
        quota_event_id: approval.quota_event_id.clone(),
        target: approval.target.clone(),
        workdir: approval.workdir.clone(),
        sandbox: approval.sandbox,
        timeout: Duration::from_secs(approval.timeout_secs),
        goal_revision: approval.goal_revision,
        plan_snapshot: approval.plan_snapshot.clone(),
        upstream_approval_id: approval.upstream_approval_id.clone(),
        upstream_run_id: approval.upstream_run_id.clone(),
        upstream_run_status: approval.upstream_run_status,
    };
    validate_upstream_continuity_evidence(transaction, owner, &request).map_err(|_| {
        GoalStoreError::TakeoverBoundaryChanged {
            id: approval.approval_id.clone(),
        }
    })
}

fn enum_column<T>(row: &Row<'_>, index: usize) -> rusqlite::Result<T>
where
    T: FromStr<Err = GoalStoreError>,
{
    let value: String = row.get(index)?;
    value.parse().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn optional_enum_column<T>(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<T>>
where
    T: FromStr<Err = GoalStoreError>,
{
    let value: Option<String> = row.get(index)?;
    value
        .map(|value| {
            value.parse().map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
            })
        })
        .transpose()
}

fn counter_column(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Integer, Box::new(error))
    })
}

fn timestamp_column(row: &Row<'_>, index: usize) -> rusqlite::Result<DateTime<Utc>> {
    timestamp_from_millis(index, row.get(index)?)
}

fn optional_timestamp_column(
    row: &Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<DateTime<Utc>>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| timestamp_from_millis(index, value))
        .transpose()
}

fn timestamp_from_millis(index: usize, value: i64) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            Type::Integer,
            Box::new(GoalStoreError::CorruptData(format!(
                "timestamp {value} is outside the supported range"
            ))),
        )
    })
}

fn normalize_timestamp(value: DateTime<Utc>) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(value.timestamp_millis()).ok_or_else(|| {
        GoalStoreError::InvalidInput("timestamp is outside the supported range".into())
    })
}

fn counter_to_i64(value: u64, field: &str) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| GoalStoreError::CorruptData(format!("{field} is outside SQLite range")))
}

fn map_create_error(error: rusqlite::Error, id: &str) -> GoalStoreError {
    match error {
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == ErrorCode::ConstraintViolation =>
        {
            GoalStoreError::AlreadyExists { id: id.to_string() }
        }
        other => GoalStoreError::Sqlite(other),
    }
}

fn ends_with_path_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    {
        bytes.ends_with(b"\\") || bytes.ends_with(b"/")
    }
    #[cfg(not(windows))]
    {
        bytes.ends_with(b"/")
    }
}

/// Normalize a goal database path into a stable per-file lock key without
/// creating directories or files on disk.
///
/// Canonicalizes the deepest existing ancestor and replays any not-yet-created
/// trailing components so `open` (before file/parent creation) and subsequent
/// `open` / `open_readonly` calls (after creation) map to the same shard key.
/// On Windows, non-verbatim DOS trailing dots and spaces are normalized across
/// replayed path components to match Win32 and SQLite path resolution while
/// preserving verbatim (`\\?\` and `\\?\UNC\`) path boundaries. On Windows and
/// macOS, the key is case-folded so case-varied spellings of the same file
/// share one mutex; Linux preserves exact case.
fn canonical_lock_key(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() || path.file_name().is_none() || ends_with_path_separator(path) {
        return Err(GoalStoreError::InvalidInput(
            "goal database path must include a file name".into(),
        ));
    }
    #[cfg(windows)]
    let verbatim = is_windows_verbatim(path);
    #[cfg(windows)]
    if !verbatim {
        for component in path.components() {
            if let Component::Normal(name) = component {
                let _ = trim_windows_component(name)?;
            }
        }
    }
    let absolute = std::path::absolute(path)?;
    if absolute.file_name().is_none() || ends_with_path_separator(&absolute) {
        return Err(GoalStoreError::InvalidInput(
            "goal database path must include a file name".into(),
        ));
    }
    let mut cursor = absolute.as_path();
    let mut tail = Vec::new();
    let canonical_base = loop {
        match std::fs::canonicalize(cursor) {
            Ok(canonical) => break canonical,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(parent) = cursor.parent() else {
                    return Err(error.into());
                };
                let component = cursor
                    .components()
                    .next_back()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
                if matches!(component, Component::RootDir | Component::Prefix(_)) {
                    return Err(error.into());
                }
                tail.push(component);
                cursor = parent;
            }
            Err(error) => return Err(error.into()),
        }
    };
    let mut resolved = canonical_base;
    for component in tail.into_iter().rev() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                #[cfg(windows)]
                if !verbatim {
                    resolved.push(trim_windows_component(name)?);
                    continue;
                }
                resolved.push(name);
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    if resolved.file_name().is_none() {
        return Err(GoalStoreError::InvalidInput(
            "goal database path must include a file name".into(),
        ));
    }
    Ok(fold_lock_key_case(resolved))
}

#[cfg(windows)]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    if let Some(utf8) = path.to_str() {
        return PathBuf::from(utf8.to_lowercase());
    }
    let mut folded = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if let Some(ch) = char::from_u32(u32::from(unit)) {
            let mut buf = [0_u16; 2];
            for lower in ch.to_lowercase() {
                folded.extend_from_slice(lower.encode_utf16(&mut buf));
            }
        } else {
            folded.push(unit);
        }
    }
    PathBuf::from(std::ffi::OsString::from_wide(&folded))
}

#[cfg(target_os = "macos")]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    if let Some(utf8) = path.to_str() {
        return PathBuf::from(utf8.to_lowercase());
    }
    let bytes = path.as_os_str().as_bytes().to_ascii_lowercase();
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    path
}

fn require_existing_goal_database(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(GoalStoreError::InvalidInput(
            "goal database parent must be a real directory".into(),
        ));
    }
    #[cfg(windows)]
    {
        let pinned = vyane_core::securefile::pin_directory(parent).map_err(map_securefile_error)?;
        drop(pinned);
    }
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error.into());
        }
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(GoalStoreError::InvalidInput(
            "goal database must be a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if parent_metadata.permissions().mode() & 0o022 != 0 {
            return Err(GoalStoreError::InvalidInput(
                "goal database parent must not be group- or world-writable".into(),
            ));
        }
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(GoalStoreError::InvalidInput(
                "goal database must be a private regular file".into(),
            ));
        }
    }
    #[cfg(windows)]
    {
        reject_existing_sidecar_symlinks(path)?;
        validate_database_files_strict(path)?;
    }
    Ok(())
}

fn user_version(connection: &Connection) -> Result<u32> {
    let value: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    u32::try_from(value)
        .map_err(|_| GoalStoreError::CorruptData("invalid goal schema version".into()))
}

fn require_empty_schema(connection: &Connection) -> Result<()> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    if count == 0 {
        Ok(())
    } else {
        Err(GoalStoreError::CorruptData(
            "unversioned goal database contains schema objects".into(),
        ))
    }
}

fn validate_schema(connection: &Connection) -> Result<()> {
    let found = user_version(connection)?;
    if found != SCHEMA_VERSION {
        return Err(GoalStoreError::CorruptData(format!(
            "expected schema {SCHEMA_VERSION}, found schema {found}"
        )));
    }
    for (kind, name) in [
        ("table", "goals"),
        ("table", "goal_events"),
        ("table", "goal_verifications"),
        ("table", "goal_pursuit_checkpoints"),
        ("table", "goal_takeover_approvals"),
        ("trigger", "goal_events_immutable_update"),
        ("trigger", "goal_events_immutable_delete"),
        ("trigger", "goal_verifications_immutable_update"),
        ("trigger", "goal_verifications_immutable_delete"),
        ("index", "goals_owner_worker_lease_idx"),
        ("index", "goals_owner_lease_idx"),
        ("index", "goal_takeover_approvals_owner_goal_idx"),
        ("index", "goal_takeover_approvals_owner_status_idx"),
        ("index", "goal_takeover_approvals_upstream_idx"),
    ] {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = ?1 AND name = ?2)",
            params![kind, name],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(GoalStoreError::CorruptData(format!(
                "goal schema is missing {kind} `{name}`"
            )));
        }
    }
    for name in ["continuity_policy_json", "continuity_state_json"] {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('goals') WHERE name = ?1)",
            [name],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(GoalStoreError::CorruptData(format!(
                "goal schema is missing column `goals.{name}`"
            )));
        }
    }
    for name in [
        "upstream_approval_id",
        "upstream_run_id",
        "upstream_run_status",
    ] {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('goal_takeover_approvals') WHERE name = ?1)",
            [name],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(GoalStoreError::CorruptData(format!(
                "goal schema is missing column `goal_takeover_approvals.{name}`"
            )));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_verbatim(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(std::path::Component::Prefix(prefix)) if prefix.kind().is_verbatim()
    )
}

#[cfg(windows)]
fn trim_windows_component(name: &std::ffi::OsStr) -> Result<std::ffi::OsString> {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    let mut units: Vec<u16> = name.encode_wide().collect();
    while matches!(units.last().copied(), Some(0x0020 | 0x002E)) {
        units.pop();
    }
    if units.is_empty() {
        return Err(GoalStoreError::InvalidInput(
            "goal database path must include a file name".into(),
        ));
    }
    Ok(std::ffi::OsString::from_wide(&units))
}

#[cfg(any(unix, windows))]
const DATABASE_CREATE_ATTEMPTS: usize = 128;
#[cfg(any(unix, windows))]
const DATABASE_CREATE_PREFIX: &str = ".vyane-goal-db-create";
#[cfg(any(unix, windows))]
static DATABASE_CREATE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn prepare_database_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.try_exists()? {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(GoalStoreError::InvalidInput(
            "goal database parent must be a real directory".into(),
        ));
    }
    if parent_metadata.permissions().mode() & 0o022 != 0 {
        return Err(GoalStoreError::InvalidInput(
            "goal database parent must not be group- or world-writable".into(),
        ));
    }
    // Avoid opening and closing a raw descriptor on an already-published SQLite
    // path; closing any descriptor to an inode discards this process's POSIX
    // record locks on that inode.
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(GoalStoreError::InvalidInput(
                "goal database path must not be a symlink".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let candidate = create_closed_database_candidate(parent)?;
            publish_database_candidate(&candidate, path)?;
        }
        Err(error) => return Err(error.into()),
    }
    validate_unix_database_file(path)
}

#[cfg(unix)]
fn validate_unix_database_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(GoalStoreError::InvalidInput(
            "goal database path must not be a symlink".into(),
        ));
    }
    if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
        return Err(GoalStoreError::InvalidInput(
            "goal database must be a private regular file".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn create_closed_database_candidate(parent: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    for _ in 0..DATABASE_CREATE_ATTEMPTS {
        let sequence = DATABASE_CREATE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            "{DATABASE_CREATE_PREFIX}-{}-{sequence}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                let configured = (|| -> std::io::Result<()> {
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    let metadata = file.metadata()?;
                    if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "new goal database candidate is not a private regular file",
                        ));
                    }
                    Ok(())
                })();
                drop(file);
                if let Err(error) = configured {
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error.into());
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not reserve a unique goal database candidate",
    )
    .into())
}

#[cfg(unix)]
fn publish_database_candidate(candidate: &Path, path: &Path) -> Result<()> {
    let published = std::fs::hard_link(candidate, path);
    let _ = std::fs::remove_file(candidate);
    match published {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_unix_database_file(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    if !is_windows_verbatim(path)
        && let Some(file_name) = path.file_name()
        && let Ok(trimmed) = trim_windows_component(file_name)
        && trimmed != file_name
    {
        let base = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(trimmed),
            _ => PathBuf::from(trimmed),
        };
        let mut value = base.into_os_string();
        value.push(suffix);
        return PathBuf::from(value);
    }
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[cfg(windows)]
fn map_securefile_error(error: vyane_core::securefile::SecureFileError) -> GoalStoreError {
    match error {
        vyane_core::securefile::SecureFileError::Io { message, source } => {
            if message.contains("Too many levels of symbolic links")
                || matches!(
                    source.kind(),
                    std::io::ErrorKind::IsADirectory | std::io::ErrorKind::NotADirectory
                )
            {
                GoalStoreError::InvalidInput(message)
            } else {
                GoalStoreError::Io(source)
            }
        }
        other => GoalStoreError::InvalidInput(other.to_string()),
    }
}

#[cfg(windows)]
fn ensure_parent_directory(parent: &Path) -> Result<()> {
    let absolute_parent = std::path::absolute(parent)?;
    let mut existing = absolute_parent.clone();
    let mut missing = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(error.into());
                };
                missing.push(name);
                if !existing.pop() {
                    return Err(error.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    let pinned = vyane_core::securefile::pin_directory(&existing).map_err(map_securefile_error)?;
    drop(pinned);
    for name in missing.into_iter().rev() {
        existing.push(name);
        match std::fs::create_dir(&existing) {
            Ok(()) => {
                vyane_core::securefile::make_private(
                    &existing,
                    Some(vyane_core::securefile::PRIVATE_DIR_MODE),
                )
                .map_err(map_securefile_error)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let pinned =
        vyane_core::securefile::pin_directory(&absolute_parent).map_err(map_securefile_error)?;
    drop(pinned);
    Ok(())
}

#[cfg(windows)]
fn create_closed_database_candidate(parent: &Path) -> Result<PathBuf> {
    use vyane_core::securefile::{
        OpenFlags as SecureOpenFlags, PRIVATE_FILE_MODE, SecureTarget, make_private_fd,
        open_nofollow, private_problem,
    };

    for _ in 0..DATABASE_CREATE_ATTEMPTS {
        let sequence = DATABASE_CREATE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            "{DATABASE_CREATE_PREFIX}-{}-{sequence}",
            std::process::id()
        ));
        match open_nofollow(
            &candidate,
            SecureOpenFlags::RDWR | SecureOpenFlags::CREAT | SecureOpenFlags::EXCL,
            PRIVATE_FILE_MODE,
        ) {
            Ok(file) => {
                let configured = (|| -> Result<()> {
                    make_private_fd(&file, PRIVATE_FILE_MODE).map_err(map_securefile_error)?;
                    if private_problem(SecureTarget::File(&file), None, false)
                        .map_err(map_securefile_error)?
                        .is_some()
                    {
                        return Err(GoalStoreError::InvalidInput(
                            "new goal database candidate is not a private regular file".into(),
                        ));
                    }
                    Ok(())
                })();
                drop(file);
                if let Err(error) = configured {
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.io_kind() == Some(std::io::ErrorKind::AlreadyExists) => {}
            Err(error) => return Err(map_securefile_error(error)),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not reserve a unique goal database candidate",
    )
    .into())
}

#[cfg(windows)]
const WINDOWS_ERROR_ACCESS_DENIED: i32 = 5;
#[cfg(windows)]
const WINDOWS_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const WINDOWS_TRANSIENT_RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(2),
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(120),
];

#[cfg(windows)]
fn is_transient_windows_io(error: &std::io::Error, allow_access_denied: bool) -> bool {
    match error.raw_os_error() {
        Some(WINDOWS_ERROR_SHARING_VIOLATION) => true,
        Some(WINDOWS_ERROR_ACCESS_DENIED) => allow_access_denied,
        _ => false,
    }
}

#[cfg(windows)]
fn is_transient_windows_securefile(
    error: &vyane_core::securefile::SecureFileError,
    allow_access_denied: bool,
) -> bool {
    match error {
        vyane_core::securefile::SecureFileError::Io { source, .. } => {
            is_transient_windows_io(source, allow_access_denied)
        }
        _ => false,
    }
}

#[cfg(windows)]
fn retry_windows_transient<T, E>(
    mut operation: impl FnMut() -> std::result::Result<T, E>,
    is_transient: impl Fn(&E) -> bool,
) -> std::result::Result<T, E> {
    for delay in WINDOWS_TRANSIENT_RETRY_DELAYS {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error) if is_transient(&error) => std::thread::sleep(delay),
            Err(error) => return Err(error),
        }
    }
    operation()
}

#[cfg(windows)]
fn publish_database_candidate(candidate: &Path, path: &Path) -> Result<()> {
    let published = retry_windows_transient(
        || std::fs::hard_link(candidate, path),
        |error| is_transient_windows_io(error, true),
    );
    let _ = retry_windows_transient(
        || std::fs::remove_file(candidate),
        |error| is_transient_windows_io(error, true),
    );
    match published {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_database_files_strict(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn prepare_database_path(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_parent_directory(parent)?;
    reject_symlink_components(path)?;
    reject_existing_sidecar_symlinks(path)?;

    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let candidate = create_closed_database_candidate(parent)?;
            publish_database_candidate(&candidate, path)?;
        }
        Err(error) => return Err(error.into()),
    }
    validate_database_files_strict(path)
}

#[cfg(windows)]
fn reject_symlink_components(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pinned = vyane_core::securefile::pin_directory(parent).map_err(map_securefile_error)?;
    drop(pinned);
    match retry_windows_transient(
        || std::fs::symlink_metadata(path),
        |error| is_transient_windows_io(error, false),
    ) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(GoalStoreError::InvalidInput(
            "goal database path must not be a symlink".into(),
        )),
        Ok(metadata) if !metadata.is_file() => Err(GoalStoreError::InvalidInput(
            "goal database must be a regular file".into(),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn reject_existing_sidecar_symlinks(path: &Path) -> Result<()> {
    for candidate in [sqlite_sidecar(path, "-wal"), sqlite_sidecar(path, "-shm")] {
        match retry_windows_transient(
            || std::fs::symlink_metadata(&candidate),
            |error| is_transient_windows_io(error, true),
        ) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(GoalStoreError::InvalidInput(
                    "goal database sidecars must not be symlinks".into(),
                ));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(GoalStoreError::InvalidInput(
                    "goal database files must be regular files".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_database_files_strict(path: &Path) -> Result<()> {
    validate_database_file(path, true, false)?;
    validate_database_file(&sqlite_sidecar(path, "-wal"), false, false)?;
    validate_database_file(&sqlite_sidecar(path, "-shm"), false, false)
}

#[cfg(windows)]
fn validate_database_files(path: &Path) -> Result<()> {
    use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};

    validate_database_file(path, true, false)?;
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_is_non_private_mode = matches!(
        retry_windows_transient(
            || private_problem(SecureTarget::Path(parent), None, false),
            |error| is_transient_windows_securefile(error, false),
        ),
        Ok(Some(PrivateProblem::Mode))
    );
    validate_database_file(
        &sqlite_sidecar(path, "-wal"),
        false,
        parent_is_non_private_mode,
    )?;
    validate_database_file(
        &sqlite_sidecar(path, "-shm"),
        false,
        parent_is_non_private_mode,
    )
}

#[cfg(windows)]
fn validate_database_file(
    path: &Path,
    required: bool,
    tighten_inherited_sidecar: bool,
) -> Result<()> {
    use vyane_core::securefile::{
        PRIVATE_FILE_MODE, PrivateProblem, SecureTarget, make_private, private_problem,
    };

    let allow_access_denied = !required;
    match retry_windows_transient(
        || std::fs::symlink_metadata(path),
        |error| is_transient_windows_io(error, allow_access_denied),
    ) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(GoalStoreError::InvalidInput(
                "goal database files must not be symlinks".into(),
            ));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(GoalStoreError::InvalidInput(
                "goal database must be a regular file".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }

    match retry_windows_transient(
        || private_problem(SecureTarget::Path(path), None, false),
        |error| is_transient_windows_securefile(error, allow_access_denied),
    ) {
        Ok(None) => Ok(()),
        Ok(Some(PrivateProblem::Mode)) if tighten_inherited_sidecar => {
            match retry_windows_transient(
                || make_private(path, Some(PRIVATE_FILE_MODE)),
                |error| is_transient_windows_securefile(error, allow_access_denied),
            ) {
                Ok(()) => {}
                Err(error) if !required && error.io_kind() == Some(std::io::ErrorKind::NotFound) => {
                    return Ok(());
                }
                Err(error) => return Err(map_securefile_error(error)),
            }
            match retry_windows_transient(
                || private_problem(SecureTarget::Path(path), None, false),
                |error| is_transient_windows_securefile(error, allow_access_denied),
            ) {
                Ok(None) => Ok(()),
                Ok(Some(PrivateProblem::Owner)) => Err(GoalStoreError::InvalidInput(
                    "goal database file must be owned by the current user and must not be a symlink or junction"
                        .into(),
                )),
                Ok(Some(PrivateProblem::Mode)) => Err(GoalStoreError::InvalidInput(
                    "goal database must be a private regular file".into(),
                )),
                Err(error) if !required && error.io_kind() == Some(std::io::ErrorKind::NotFound) => {
                    Ok(())
                }
                Err(error) => Err(map_securefile_error(error)),
            }
        }
        Ok(Some(PrivateProblem::Owner)) => Err(GoalStoreError::InvalidInput(
            "goal database file must be owned by the current user and must not be a symlink or junction"
                .into(),
        )),
        Ok(Some(PrivateProblem::Mode)) => Err(GoalStoreError::InvalidInput(
            "goal database must be a private regular file".into(),
        )),
        Err(error) if !required && error.io_kind() == Some(std::io::ErrorKind::NotFound) => Ok(()),
        Err(error) => Err(map_securefile_error(error)),
    }
}

#[cfg(not(any(unix, windows)))]
fn prepare_database_path(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|value| !value.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    Ok(())
}

#[cfg(test)]
fn enable_wal(connection: &Connection) -> Result<()> {
    vyane_store::enable_wal(connection).map_err(GoalStoreError::from)
}

#[cfg(test)]
fn process_connection_lock(path: &Path) -> Result<Arc<std::sync::RwLock<()>>> {
    vyane_store::process_lifecycle_lock(path).map_err(GoalStoreError::from)
}

#[cfg(test)]
impl SqliteGoalStore {
    /// Per-path lifecycle lock shared by every handle aliasing this file.
    fn lifecycle_lock(&self) -> Arc<std::sync::RwLock<()>> {
        process_connection_lock(&self.path).expect("resolve goal lifecycle lock")
    }
}

#[cfg(test)]
mod tests {
    use rusqlite::OpenFlags;

    use super::*;

    #[test]
    fn enable_wal_verifies_journal_mode_readback_and_fails_closed_when_unsupported() {
        let memory = Connection::open_in_memory().expect("open in-memory sqlite connection");
        let memory_err = enable_wal(&memory)
            .expect_err("in-memory connection cannot enter WAL mode and must fail closed");
        assert!(
            matches!(
                &memory_err,
                GoalStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
            ),
            "expected Unsupported Io error on in-memory WAL failure, got {memory_err:?}"
        );
        let memory_msg = memory_err.to_string();
        assert!(
            memory_msg.contains("WAL") && memory_msg.contains("memory"),
            "error message must name WAL and the returned mode, got: {memory_msg}"
        );

        let temp = Connection::open("").expect("open anonymous temporary sqlite connection");
        let temp_err = enable_wal(&temp)
            .expect_err("anonymous temporary database cannot enter WAL mode and must fail closed");
        assert!(
            matches!(
                &temp_err,
                GoalStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
            ),
            "expected Unsupported Io error on temporary db WAL failure, got {temp_err:?}"
        );

        let directory = crate::test_support::private_tempdir();
        let db_path = directory.path().join("wal-readback.sqlite3");
        {
            let writer = Connection::open(&db_path).expect("create DELETE-mode sqlite file");
            let mode: String = writer
                .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
                .expect("set DELETE journal mode");
            assert!(mode.eq_ignore_ascii_case("delete"));
        }

        let readonly = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .expect("open readonly DELETE-mode sqlite connection");
        let readonly_err = enable_wal(&readonly)
            .expect_err("read-only DELETE-mode connection must fail closed when enabling WAL");
        assert!(
            matches!(
                &readonly_err,
                GoalStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
            ) || matches!(&readonly_err, GoalStoreError::Sqlite(_)),
            "expected fail-closed WAL error on readonly handle, got {readonly_err:?}"
        );
        drop(readonly);

        let rw = Connection::open(&db_path).expect("open read-write sqlite connection");
        enable_wal(&rw).expect("read-write disk database must enter WAL mode");
        let applied: String = rw
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .expect("read back journal_mode");
        assert!(
            applied.eq_ignore_ascii_case("wal"),
            "expected wal journal_mode after enable_wal, got `{applied}`"
        );
        enable_wal(&rw).expect("enable_wal must be idempotent once WAL is active");
    }

    #[test]
    fn canonical_lock_key_resolves_uncreated_files_aliases_and_platform_case() {
        let directory = crate::test_support::private_tempdir();
        let uncreated_nested = directory
            .path()
            .join("uncreated-a")
            .join("uncreated-b")
            .join("goals.sqlite3");
        let pre_create_key =
            canonical_lock_key(&uncreated_nested).expect("lock key for uncreated nested path");
        assert!(
            !directory.path().join("uncreated-a").exists(),
            "canonical_lock_key must not create directories on disk"
        );

        let store = SqliteGoalStore::open(&uncreated_nested).expect("open nested goal store");
        let post_create_key =
            canonical_lock_key(&uncreated_nested).expect("lock key after nested database creation");
        assert_eq!(
            pre_create_key, post_create_key,
            "lock key must remain stable before and after parent/file creation"
        );
        drop(store);

        let direct = directory.path().join("goals.sqlite3");
        let dotted = directory.path().join(".").join("goals.sqlite3");
        let via_uncreated_parent = directory
            .path()
            .join("phantom")
            .join("..")
            .join("goals.sqlite3");
        assert_eq!(
            canonical_lock_key(&direct).expect("direct key"),
            canonical_lock_key(&dotted).expect("dotted key")
        );
        assert_eq!(
            canonical_lock_key(&direct).expect("direct key"),
            canonical_lock_key(&via_uncreated_parent).expect("parent-traversal key")
        );

        #[cfg(any(windows, target_os = "macos"))]
        {
            let upper = directory.path().join("GOALS.SQLITE3");
            let mixed = directory.path().join("Goals.Sqlite3");
            let uncreated_lower = directory.path().join("case-dir").join("goals.sqlite3");
            let uncreated_mixed = directory.path().join("Case-Dir").join("Goals.Sqlite3");
            assert_eq!(
                canonical_lock_key(&uncreated_lower).expect("uncreated lowercase nested key"),
                canonical_lock_key(&uncreated_mixed).expect("uncreated mixed-case nested key")
            );
            assert_eq!(
                canonical_lock_key(&direct).expect("lowercase key"),
                canonical_lock_key(&upper).expect("uppercase key before file creation")
            );
            assert_eq!(
                canonical_lock_key(&direct).expect("lowercase key"),
                canonical_lock_key(&mixed).expect("mixed-case key before file creation")
            );
            let _created = SqliteGoalStore::open(&mixed).expect("open mixed-case goal store");
            assert_eq!(
                canonical_lock_key(&direct).expect("lowercase key after creation"),
                canonical_lock_key(&upper).expect("uppercase key after creation")
            );
        }

        #[cfg(windows)]
        {
            let direct_key = canonical_lock_key(&direct).expect("direct windows key");
            let trailing_dot = directory.path().join("goals.sqlite3.");
            let trailing_dots = directory.path().join("goals.sqlite3...");
            let nested_trailing_dot = directory
                .path()
                .join("uncreated-dot.")
                .join("goals.sqlite3.");
            let nested_clean = directory.path().join("uncreated-dot").join("goals.sqlite3");
            assert_eq!(
                direct_key,
                canonical_lock_key(&trailing_dot).expect("trailing-dot alias key")
            );
            assert_eq!(
                direct_key,
                canonical_lock_key(&trailing_dots).expect("multi-trailing-dot alias key")
            );
            assert_eq!(
                canonical_lock_key(&nested_clean).expect("nested clean key"),
                canonical_lock_key(&nested_trailing_dot).expect("nested trailing-dot key")
            );

            let forward_slashes = PathBuf::from(direct.to_string_lossy().replace('\\', "/"));
            assert_eq!(
                direct_key,
                canonical_lock_key(&forward_slashes).expect("forward-slash alias key")
            );

            let canonical_dir = std::fs::canonicalize(directory.path()).expect("canonical dir");
            let verbatim_direct = canonical_dir.join("goals.sqlite3");
            assert_eq!(
                direct_key,
                canonical_lock_key(&verbatim_direct).expect("verbatim prefix alias key")
            );

            let direct_str = direct.to_string_lossy();
            if let Some((drive, rest)) = direct_str.split_once(":\\")
                && drive.len() == 1
                && drive.bytes().all(|byte| byte.is_ascii_alphabetic())
            {
                let flipped_drive = if drive.bytes().all(|byte| byte.is_ascii_uppercase()) {
                    drive.to_ascii_lowercase()
                } else {
                    drive.to_ascii_uppercase()
                };
                let flipped = PathBuf::from(format!("{flipped_drive}:\\{rest}"));
                assert_eq!(
                    direct_key,
                    canonical_lock_key(&flipped).expect("case-flipped drive alias key")
                );
            }

            assert!(matches!(
                canonical_lock_key(&directory.path().join("...")),
                Err(GoalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                canonical_lock_key(&directory.path().join("   ")),
                Err(GoalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                canonical_lock_key(Path::new(r"C:\...")),
                Err(GoalStoreError::InvalidInput(_))
            ));
        }

        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let upper = directory.path().join("GOALS.SQLITE3");
            assert_ne!(
                canonical_lock_key(&direct).expect("lowercase linux key"),
                canonical_lock_key(&upper).expect("uppercase linux key"),
                "Linux must preserve exact case semantics in lock keys"
            );
            let lower_store = SqliteGoalStore::open(&direct).expect("open lowercase linux store");
            let upper_store = SqliteGoalStore::open(&upper).expect("open uppercase linux store");
            assert!(
                !Arc::ptr_eq(&lower_store.lifecycle_lock(), &upper_store.lifecycle_lock()),
                "distinct-case files on Linux must not share one process mutex"
            );
        }

        assert!(matches!(
            canonical_lock_key(Path::new("")),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            canonical_lock_key(&directory.path().join("..")),
            Err(GoalStoreError::InvalidInput(_))
        ));
        let trailing_sep =
            PathBuf::from(format!("{}{}", direct.display(), std::path::MAIN_SEPARATOR));
        assert!(matches!(
            canonical_lock_key(&trailing_sep),
            Err(GoalStoreError::InvalidInput(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_lock_key_normalizes_trailing_dots_spaces_and_verbatim_bounds() {
        let directory = crate::test_support::private_tempdir();
        let direct = directory.path().join("goals.sqlite3");
        let trailing_dot = directory.path().join("goals.sqlite3.");
        let trailing_dots = directory.path().join("goals.sqlite3...");
        let trailing_space = directory.path().join("goals.sqlite3 ");
        let trailing_spaces = directory.path().join("goals.sqlite3   ");
        let trailing_dot_space = directory.path().join("goals.sqlite3. ");
        let trailing_space_dot = directory.path().join("goals.sqlite3 .");
        let trailing_mixed = directory.path().join("goals.sqlite3 . . ");

        let pre_direct = canonical_lock_key(&direct).expect("direct pre-create key");
        for (label, alias) in [
            ("single trailing dot", &trailing_dot),
            ("multiple trailing dots", &trailing_dots),
            ("single trailing space", &trailing_space),
            ("multiple trailing spaces", &trailing_spaces),
            ("trailing dot-space", &trailing_dot_space),
            ("trailing space-dot", &trailing_space_dot),
            ("mixed trailing dots and spaces", &trailing_mixed),
        ] {
            assert_eq!(
                pre_direct,
                canonical_lock_key(alias).expect(label),
                "Windows non-verbatim alias `{label}` must match direct key before creation"
            );
        }

        if let Ok(cwd) = std::env::current_dir() {
            let cwd_prefix = cwd.components().take(2).collect::<Vec<_>>();
            let dir_prefix = direct.components().take(2).collect::<Vec<_>>();
            if cwd_prefix.len() == 2 && cwd_prefix == dir_prefix {
                let mut relative = PathBuf::new();
                for component in cwd.components().skip(2) {
                    if matches!(component, Component::Normal(_)) {
                        relative.push("..");
                    }
                }
                for component in trailing_dot_space.components().skip(2) {
                    relative.push(component.as_os_str());
                }
                assert!(!relative.is_absolute());
                assert_eq!(
                    pre_direct,
                    canonical_lock_key(&relative).expect("relative trailing-dot-space path key")
                );
            }
        }

        let uncreated_clean = directory
            .path()
            .join("uncreated-a")
            .join("uncreated-b")
            .join("goals.sqlite3");
        let uncreated_dots = directory
            .path()
            .join("uncreated-a.")
            .join("uncreated-b...")
            .join("goals.sqlite3.");
        let uncreated_spaces = directory
            .path()
            .join("uncreated-a ")
            .join("uncreated-b   ")
            .join("goals.sqlite3 ");
        let uncreated_mixed = directory
            .path()
            .join("UnCrEaTeD-A . ")
            .join("UnCrEaTeD-B. ")
            .join("GoAlS.SqLiTe3 . ");

        let pre_uncreated =
            canonical_lock_key(&uncreated_clean).expect("clean uncreated ancestor key");
        for (label, alias) in [
            ("uncreated ancestor trailing dots", &uncreated_dots),
            ("uncreated ancestor trailing spaces", &uncreated_spaces),
            (
                "uncreated ancestor mixed dots/spaces/case",
                &uncreated_mixed,
            ),
        ] {
            assert_eq!(
                pre_uncreated,
                canonical_lock_key(alias).expect(label),
                "Windows alias `{label}` must match clean uncreated ancestor key"
            );
        }
        assert!(
            !directory.path().join("uncreated-a").exists(),
            "canonical_lock_key must not create ancestor directories on disk"
        );

        let store_direct = SqliteGoalStore::open(&direct).expect("open direct store");
        let store_trailing_dot =
            SqliteGoalStore::open(&trailing_dot).expect("open trailing-dot store");
        let store_trailing_space =
            SqliteGoalStore::open(&trailing_space).expect("open trailing-space store");
        let store_mixed =
            SqliteGoalStore::open(&trailing_dot_space).expect("open trailing-dot-space store");
        let store_readonly = SqliteGoalStore::open_readonly(&trailing_mixed)
            .expect("open readonly mixed trailing alias store");
        assert!(Arc::ptr_eq(
            &store_direct.lifecycle_lock(),
            &store_trailing_dot.lifecycle_lock()
        ));
        assert!(Arc::ptr_eq(
            &store_direct.lifecycle_lock(),
            &store_trailing_space.lifecycle_lock()
        ));
        assert!(Arc::ptr_eq(
            &store_direct.lifecycle_lock(),
            &store_mixed.lifecycle_lock()
        ));
        assert!(Arc::ptr_eq(
            &store_direct.lifecycle_lock(),
            &store_readonly.lifecycle_lock()
        ));

        for (label, alias) in [
            ("trailing-dot post-create", &trailing_dot),
            ("trailing-space post-create", &trailing_space),
            ("mixed post-create", &trailing_mixed),
        ] {
            assert_eq!(pre_direct, canonical_lock_key(alias).expect(label));
        }
        assert_eq!(
            sqlite_sidecar(&trailing_dot, "-wal"),
            sqlite_sidecar(&direct, "-wal")
        );
        assert_eq!(
            sqlite_sidecar(&trailing_space, "-wal"),
            sqlite_sidecar(&direct, "-wal")
        );
        assert_eq!(
            sqlite_sidecar(&trailing_dot_space, "-shm"),
            sqlite_sidecar(&direct, "-shm")
        );

        let at = DateTime::from_timestamp(1_700_000_000, 0).expect("timestamp");
        let mut goal = NewGoal::new("Windows trailing alias goal", at);
        goal.id = Some("win-trailing-alias-1".into());
        store_direct
            .create("local", goal)
            .expect("create goal via direct handle");
        assert!(
            store_trailing_space
                .get("local", "win-trailing-alias-1")
                .expect("read goal via trailing-space handle")
                .is_some()
        );
        assert!(
            store_readonly
                .get("local", "win-trailing-alias-1")
                .expect("read goal via mixed trailing readonly handle")
                .is_some()
        );

        let _created_nested =
            SqliteGoalStore::open(&uncreated_clean).expect("create uncreated nested goal store");
        for (label, alias) in [
            ("nested clean post-create", &uncreated_clean),
            ("nested dots post-create", &uncreated_dots),
            ("nested spaces post-create", &uncreated_spaces),
            ("nested mixed post-create", &uncreated_mixed),
        ] {
            assert_eq!(
                pre_uncreated,
                canonical_lock_key(alias).expect(label),
                "Windows alias `{label}` must remain stable after ancestor creation"
            );
        }

        // Verbatim and UNC boundary checks: verbatim paths bypass Win32 trailing
        // dot/space stripping, while non-verbatim disk and UNC paths normalize.
        assert!(is_windows_verbatim(Path::new(
            r"\\?\C:\goals\goals.sqlite3"
        )));
        assert!(is_windows_verbatim(Path::new(
            r"\\?\UNC\server\share\goals\goals.sqlite3"
        )));
        assert!(!is_windows_verbatim(Path::new(
            r"\\server\share\goals\goals.sqlite3"
        )));
        assert!(!is_windows_verbatim(&direct));

        let canonical_dir = std::fs::canonicalize(directory.path()).expect("canonicalize tempdir");
        let verbatim_clean = canonical_dir.join("goals.sqlite3");
        let verbatim_trailing_dot = canonical_dir.join("goals.sqlite3.");
        let verbatim_trailing_space = canonical_dir.join("goals.sqlite3 ");
        assert!(is_windows_verbatim(&verbatim_clean));
        assert_eq!(
            pre_direct,
            canonical_lock_key(&verbatim_clean).expect("verbatim clean key")
        );
        assert_ne!(
            pre_direct,
            canonical_lock_key(&verbatim_trailing_dot).expect("verbatim trailing-dot key"),
            "verbatim paths must preserve literal trailing dots"
        );
        assert_ne!(
            pre_direct,
            canonical_lock_key(&verbatim_trailing_space).expect("verbatim trailing-space key"),
            "verbatim paths must preserve literal trailing spaces"
        );
        assert_ne!(
            sqlite_sidecar(&verbatim_trailing_dot, "-wal"),
            sqlite_sidecar(&verbatim_clean, "-wal"),
            "verbatim sidecar paths must not strip literal trailing dots"
        );

        // Dot-only and space-only components must fail closed for filenames,
        // uncreated ancestors, and non-verbatim UNC paths.
        for invalid in [
            directory.path().join("..."),
            directory.path().join("   "),
            directory.path().join(" . "),
            directory.path().join("...").join("goals.sqlite3"),
            directory.path().join("   ").join("goals.sqlite3"),
            directory.path().join(" . ").join("goals.sqlite3"),
            PathBuf::from(r"\\server\share\dir\..."),
            PathBuf::from(r"\\server\share\dir\   "),
            PathBuf::from(r"\\server\share\dir\ . "),
        ] {
            assert!(
                matches!(
                    canonical_lock_key(&invalid),
                    Err(GoalStoreError::InvalidInput(_))
                ),
                "expected InvalidInput for invalid Windows path `{}`",
                invalid.display()
            );
        }
    }

    #[test]
    fn aliased_and_readonly_stores_share_process_lock_and_evict_weak_entry_on_drop() {
        let directory = crate::test_support::private_tempdir();
        crate::test_support::create_private_dir(&directory.path().join("nested"));
        let direct = directory.path().join("goals.sqlite3");
        let dotted = directory.path().join(".").join("goals.sqlite3");
        let via_parent = directory
            .path()
            .join("nested")
            .join("..")
            .join("goals.sqlite3");
        let other = directory.path().join("other.sqlite3");

        let a = SqliteGoalStore::open(&direct).expect("open direct goal store");
        let b = SqliteGoalStore::open(&dotted).expect("open dotted goal store");
        let c = SqliteGoalStore::open(&via_parent).expect("open parent-aliased goal store");
        let ro = SqliteGoalStore::open_readonly(&via_parent).expect("open readonly goal store");
        let d = SqliteGoalStore::open(&other).expect("open distinct goal store");

        assert!(Arc::ptr_eq(&a.lifecycle_lock(), &b.lifecycle_lock()));
        assert!(Arc::ptr_eq(&a.lifecycle_lock(), &c.lifecycle_lock()));
        assert!(Arc::ptr_eq(&a.lifecycle_lock(), &ro.lifecycle_lock()));
        assert!(!Arc::ptr_eq(&a.lifecycle_lock(), &d.lifecycle_lock()));

        #[cfg(any(windows, target_os = "macos"))]
        {
            let case_alias = SqliteGoalStore::open_readonly(directory.path().join("GOALS.SQLITE3"))
                .expect("open case-aliased readonly store");
            assert!(Arc::ptr_eq(
                &a.lifecycle_lock(),
                &case_alias.lifecycle_lock()
            ));
        }

        let stale = Arc::downgrade(&a.lifecycle_lock());
        drop((a, b, c, ro));
        assert!(
            stale.upgrade().is_none(),
            "registry must not retain a strong Arc after the last store handle drops"
        );
        let _sweep = process_connection_lock(&other).expect("sweep dead registry entries");
        assert!(stale.upgrade().is_none());
        let again = process_connection_lock(&direct).expect("allocate fresh lock after drop");
        assert!(!stale.ptr_eq(&Arc::downgrade(&again)));
    }

    #[test]
    fn multi_statement_reads_see_one_snapshot_across_a_concurrent_commit() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("snapshot.sqlite3");
        let store = SqliteGoalStore::open(&path).expect("open goal store");
        let mut goal = NewGoal::new("original", Utc::now());
        goal.id = Some("snapshot-goal".into());
        store.create("local", goal).expect("seed goal");
        let readonly = SqliteGoalStore::open_readonly(&path).expect("open readonly goal store");
        let external = Connection::open(&path).expect("open external writer");
        let title = |connection: &Connection| -> Result<String> {
            Ok(connection.query_row(
                "SELECT title FROM goals WHERE owner = 'local' AND id = 'snapshot-goal'",
                [],
                |row| row.get(0),
            )?)
        };

        for (handle, label) in [(&store, "writable"), (&readonly, "readonly")] {
            let (before, during) = handle
                .read(|transaction| {
                    let before = title(transaction)?;
                    external
                        .execute(
                            "UPDATE goals SET title = title || '+' WHERE owner = 'local' AND id = 'snapshot-goal'",
                            [],
                        )
                        .expect("commit a write between two statements of one read");
                    Ok((before, title(transaction)?))
                })
                .expect("snapshot read");
            assert_eq!(
                during, before,
                "{label}: one read call must not see a mid-call commit"
            );
            assert_eq!(
                handle
                    .read(|transaction| title(transaction))
                    .expect("next read"),
                format!("{before}+"),
                "{label}: the next read sees the committed update"
            );
        }
    }

    #[test]
    fn write_rejects_schema_upgrade_committed_while_waiting_for_the_write_lock() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("schema-race.sqlite3");
        let store = SqliteGoalStore::open(&path).expect("open goal store");

        let external = Connection::open(&path).expect("open external writer");
        external
            .execute_batch("BEGIN IMMEDIATE")
            .expect("hold the database write lock");
        let writer_store = store.clone();
        let writer = std::thread::spawn(move || {
            let mut goal = NewGoal::new("blocked", Utc::now());
            goal.id = Some("blocked-goal".into());
            writer_store.create("local", goal)
        });
        // Let the write reach `BEGIN IMMEDIATE` and wait in SQLite's busy
        // handler before the upgrade commits.
        std::thread::sleep(Duration::from_millis(300));
        external
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("advance schema version");
        external.execute_batch("COMMIT").expect("commit upgrade");

        let result = writer.join().expect("join writer");
        assert!(
            matches!(result, Err(GoalStoreError::UnsupportedSchema { .. })),
            "a write that waited for the lock must see the newer schema: {result:?}"
        );
    }

    #[test]
    fn poisoned_process_lock_recovers_without_wedging_subsequent_operations() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("poisoned.sqlite3");
        let store = SqliteGoalStore::open(&path).expect("open goal store");
        let at = DateTime::from_timestamp(1_700_000_000, 0).expect("timestamp");
        let mut seeded = NewGoal::new("Before poison", at);
        seeded.id = Some("before-poison".into());
        store.create("local", seeded).expect("seed goal");

        let poisoned_lock = Arc::clone(&store.lifecycle_lock());
        let join_result = std::thread::spawn(move || {
            let _guard = poisoned_lock.write().expect("lock before simulated panic");
            panic!("simulated thread panic while holding lifecycle lock");
        })
        .join();
        assert!(join_result.is_err());
        assert!(
            store.lifecycle_lock().is_poisoned(),
            "test fixture must actually poison lifecycle lock"
        );

        let loaded = store
            .get("local", "before-poison")
            .expect("read must recover from poisoned lifecycle lock")
            .expect("seeded goal exists");
        assert_eq!(loaded.id, "before-poison");

        let mut after = NewGoal::new("After poison", at);
        after.id = Some("after-poison".into());
        store
            .create("local", after)
            .expect("write must recover from poisoned lifecycle lock");

        let reopened = SqliteGoalStore::open(&path).expect("reopen after poison");
        let readonly = SqliteGoalStore::open_readonly(&path).expect("open_readonly after poison");
        assert!(
            reopened
                .get("local", "after-poison")
                .expect("get via reopened")
                .is_some()
        );
        assert!(
            readonly
                .get("local", "after-poison")
                .expect("get via readonly")
                .is_some()
        );
    }

    #[test]
    fn exclusive_connection_closes_sqlite_handle_before_releasing_lifecycle_lock() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("drop-order.sqlite3");
        let store = SqliteGoalStore::open(&path).expect("open goal store");
        let engine = store.engine.as_ref().expect("writable store has an engine");

        let held = engine
            .exclusive_connection()
            .expect("acquire exclusive connection");
        held.execute_batch("BEGIN EXCLUSIVE")
            .expect("hold exclusive SQLite lock inside the exclusive connection");

        let waiter_lock = Arc::clone(engine.lifecycle_lock());
        let waiter_path = path.clone();
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            waiting_tx.send(()).expect("signal waiter ready");
            let _guard = waiter_lock
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // If the guard released the lifecycle lock before closing its
            // connection, a zero-timeout `BEGIN EXCLUSIVE` could race the
            // still-closing handle and fail with `SQLITE_BUSY`.
            let raw = Connection::open_with_flags(
                &waiter_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .expect("open raw connection immediately after lifecycle lock release");
            raw.busy_timeout(Duration::ZERO).expect("zero busy timeout");
            raw.execute_batch("BEGIN EXCLUSIVE")
                .expect("exclusive lock must be free before the lifecycle lock is released");
            raw.execute_batch("ROLLBACK").expect("rollback probe");
        });

        waiting_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("waiter started");
        std::thread::sleep(Duration::from_millis(25));
        drop(held);
        waiter
            .join()
            .expect("Connection must finish closing before the lifecycle lock is released");
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
mod windows_securefile_tests {
    use std::path::Path;
    use std::process::Command;

    use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};

    use super::*;

    fn grant_everyone_read(path: &Path, inheritable: bool) {
        let permission = if inheritable {
            "*S-1-1-0:(OI)(CI)R"
        } else {
            "*S-1-1-0:R"
        };
        let output = Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(permission)
            .output()
            .expect("run icacls");
        assert!(
            output.status.success(),
            "icacls failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn create_junction(link: &Path, target: &Path) {
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("run mklink /J");
        assert!(
            output.status.success(),
            "mklink /J failed for {}: {}",
            link.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn open_creates_private_nested_parent_and_database_file() {
        let root = crate::test_support::private_tempdir();
        let nested = root.path().join("nested").join("goals");
        let path = nested.join("goals.sqlite");

        let store = SqliteGoalStore::open(&path).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&nested), None, false).unwrap(),
            None
        );
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
        assert_eq!(store.get("local", "goal-missing").unwrap(), None);

        let ro = SqliteGoalStore::open_readonly(&path).unwrap();
        assert_eq!(ro.get("local", "goal-missing").unwrap(), None);
    }

    #[test]
    fn open_and_open_readonly_fail_closed_on_non_private_database_or_wal_sidecar() {
        let root = crate::test_support::private_tempdir();
        let db_path = root.path().join("goals.sqlite");
        let store = SqliteGoalStore::open(&db_path).unwrap();
        let ro = SqliteGoalStore::open_readonly(&db_path).unwrap();

        grant_everyone_read(&db_path, false);
        assert_eq!(
            private_problem(SecureTarget::Path(&db_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert!(matches!(
            SqliteGoalStore::open(&db_path),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            SqliteGoalStore::open_readonly(&db_path),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.get("local", "goal-any"),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            ro.get("local", "goal-any"),
            Err(GoalStoreError::InvalidInput(_))
        ));

        let wal_db = root.path().join("wal-check.sqlite");
        let wal_store = SqliteGoalStore::open(&wal_db).unwrap();
        let wal_ro = SqliteGoalStore::open_readonly(&wal_db).unwrap();
        let wal_path = sqlite_sidecar(&wal_db, "-wal");
        std::fs::write(&wal_path, b"wal-fixture").unwrap();
        grant_everyone_read(&wal_path, false);
        assert_eq!(
            private_problem(SecureTarget::Path(&wal_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert!(matches!(
            SqliteGoalStore::open(&wal_db),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            SqliteGoalStore::open_readonly(&wal_db),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            wal_store.get("local", "goal-any"),
            Err(GoalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            wal_ro.get("local", "goal-any"),
            Err(GoalStoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn open_fails_closed_on_directories_and_junctions() {
        let root = crate::test_support::private_tempdir();

        let dir_as_db = root.path().join("dir.sqlite");
        std::fs::create_dir(&dir_as_db).unwrap();
        assert!(matches!(
            SqliteGoalStore::open(&dir_as_db),
            Err(GoalStoreError::InvalidInput(_))
        ));

        let wal_dir_db = root.path().join("wal-dir.sqlite");
        std::fs::create_dir(sqlite_sidecar(&wal_dir_db, "-wal")).unwrap();
        assert!(matches!(
            SqliteGoalStore::open(&wal_dir_db),
            Err(GoalStoreError::InvalidInput(_))
        ));

        let real_target = root.path().join("real-target");
        std::fs::create_dir(&real_target).unwrap();
        let _existing = SqliteGoalStore::open(real_target.join("goals.sqlite")).unwrap();
        let junction_parent = root.path().join("junction-parent");
        create_junction(&junction_parent, &real_target);
        let open_result = SqliteGoalStore::open(junction_parent.join("goals.sqlite"));
        let ro_result = SqliteGoalStore::open_readonly(junction_parent.join("goals.sqlite"));
        let _ = std::fs::remove_dir(&junction_parent);
        assert!(matches!(open_result, Err(GoalStoreError::InvalidInput(_))));
        assert!(matches!(ro_result, Err(GoalStoreError::InvalidInput(_))));
    }

    #[test]
    fn open_tightens_newly_created_sidecars_in_non_private_temp_parent() {
        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("goals.sqlite");
        let store = SqliteGoalStore::open(&path).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
        let goal = NewGoal::new("win goal", Utc::now());
        let created = store.create("local", goal).unwrap();
        assert_eq!(created.title, "win goal");
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None
                );
            }
        }
    }
}
