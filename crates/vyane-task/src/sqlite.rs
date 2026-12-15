use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use rusqlite::types::{Type, Value};
use rusqlite::{
    Connection, ErrorCode, OptionalExtension as _, Row, Transaction, TransactionBehavior, params,
    params_from_iter,
};
use vyane_store::{EngineConfig, SchemaSpec, SqliteEngine, StoreError};

use crate::{
    ControllerRef, FailureCode, Lease, NewTask, Result, TaskCursor, TaskDispatchPersistence,
    TaskEvent, TaskEventKind, TaskPage, TaskPersistenceStep, TaskQuery, TaskRecord, TaskSettlement,
    TaskState, TaskStore, TaskStoreError,
    model::{validate_task_digest, validate_text},
};

pub const SCHEMA_VERSION: u32 = 3;
const RECORD_SCHEMA: u32 = 1;
const TASK_SCHEMA_TAG: &str = "vyane-task";
const MIGRATION_0001: &str = include_str!("../migrations/0001_tasks.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_owner_scope.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_dispatch_persistence.sql");

const SCHEMA_OBJECTS_V1: &[(&str, &str, &str)] = &[
    ("table", "tasks", "tasks"),
    ("index", "tasks_owner_created_idx", "tasks"),
    ("index", "tasks_state_lease_idx", "tasks"),
    ("index", "tasks_ledger_run_idx", "tasks"),
    ("table", "task_events", "task_events"),
    ("index", "task_events_task_idx", "task_events"),
];
const SCHEMA_OBJECTS_V2: &[(&str, &str, &str)] = &[
    ("table", "tasks", "tasks"),
    ("index", "tasks_owner_created_idx", "tasks"),
    ("index", "tasks_owner_state_lease_idx", "tasks"),
    ("index", "tasks_owner_ledger_run_idx", "tasks"),
    ("table", "task_events", "task_events"),
    ("index", "task_events_owner_task_idx", "task_events"),
];
const SCHEMA_OBJECTS_V3: &[(&str, &str, &str)] = &[
    ("table", "tasks", "tasks"),
    ("index", "tasks_owner_created_idx", "tasks"),
    ("index", "tasks_owner_state_lease_idx", "tasks"),
    ("index", "tasks_owner_ledger_run_idx", "tasks"),
    ("table", "task_events", "task_events"),
    ("index", "task_events_owner_task_idx", "task_events"),
    (
        "table",
        "task_dispatch_persistence",
        "task_dispatch_persistence",
    ),
];

const TASK_COLUMNS: &str = "\
    id, record_schema, owner, kind, origin, state, task_digest, target_key, \
    created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision, executor_epoch, \
    controller_kind, controller_instance_id, controller_pid, controller_pgid, \
    controller_started_at_ms, controller_birth_fingerprint, lease_owner, \
    lease_expires_at_ms, ledger_run_id, failure_code";

#[cfg(test)]
const SELECT_TASK_BY_ID_SQL: &str = "\
    SELECT id, record_schema, owner, kind, origin, state, task_digest, target_key, \
    created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision, executor_epoch, \
    controller_kind, controller_instance_id, controller_pid, controller_pgid, \
    controller_started_at_ms, controller_birth_fingerprint, lease_owner, \
    lease_expires_at_ms, ledger_run_id, failure_code \
    FROM tasks WHERE owner = ?1 AND id = ?2";

const SELECT_TASK_WITH_PERSISTENCE_SQL: &str = "\
    SELECT t.id, t.record_schema, t.owner, t.kind, t.origin, t.state, t.task_digest, t.target_key, \
    t.created_at_ms, t.started_at_ms, t.updated_at_ms, t.finished_at_ms, t.revision, t.executor_epoch, \
    t.controller_kind, t.controller_instance_id, t.controller_pid, t.controller_pgid, \
    t.controller_started_at_ms, t.controller_birth_fingerprint, t.lease_owner, \
    t.lease_expires_at_ms, t.ledger_run_id, t.failure_code, \
    p.task_id, p.ledger_state, p.ledger_kind, p.session_state, p.session_kind \
    FROM tasks AS t \
    LEFT JOIN task_dispatch_persistence AS p ON p.owner = t.owner AND p.task_id = t.id \
    WHERE t.owner = ?1 AND t.id = ?2";

#[cfg(test)]
const SELECT_PERSISTENCE_BY_ID_SQL: &str = "\
    SELECT ledger_state, ledger_kind, session_state, session_kind \
    FROM task_dispatch_persistence WHERE owner = ?1 AND task_id = ?2";

const SELECT_EVENTS_BY_TASK_SQL: &str = "\
    SELECT sequence, owner, task_id, revision, occurred_at_ms, kind, from_state, \
           to_state, actor_instance, executor_epoch \
    FROM task_events WHERE owner = ?1 AND task_id = ?2 ORDER BY revision ASC";

const INSERT_TASK_SQL: &str = "\
    INSERT INTO tasks (\
        id, record_schema, owner, kind, origin, state, task_digest, target_key, \
        created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision, executor_epoch, \
        controller_kind, controller_instance_id, controller_pid, controller_pgid, \
        controller_started_at_ms, controller_birth_fingerprint, lease_owner, \
        lease_expires_at_ms, ledger_run_id, failure_code\
    ) VALUES (\
        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, \
        ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24\
    )";

const UPDATE_TASK_SQL: &str = "\
    UPDATE tasks SET \
        state = ?1, started_at_ms = ?2, updated_at_ms = ?3, finished_at_ms = ?4, \
        revision = ?5, executor_epoch = ?6, controller_kind = ?7, \
        controller_instance_id = ?8, controller_pid = ?9, controller_pgid = ?10, \
        controller_started_at_ms = ?11, controller_birth_fingerprint = ?12, \
        lease_owner = ?13, lease_expires_at_ms = ?14, ledger_run_id = ?15, \
        failure_code = ?16 \
    WHERE owner = ?17 AND id = ?18 AND revision = ?19 AND executor_epoch = ?20";

const INSERT_EVENT_SQL: &str = "\
    INSERT INTO task_events (\
        owner, task_id, revision, occurred_at_ms, kind, from_state, to_state, \
        actor_instance, executor_epoch\
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

const INSERT_PERSISTENCE_SQL: &str = "\
    INSERT INTO task_dispatch_persistence (\
        owner, task_id, ledger_state, ledger_kind, session_state, session_kind\
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

/// SQLite-backed durable task metadata.
///
/// Backed by a resident [`SqliteEngine`] shared across same-process handles via
/// a canonical-path `Weak` registry. Writes run on the engine's dedicated writer
/// connection with `PRAGMA synchronous = FULL` and automatic `SAVEPOINT` group
/// commit; reads reuse pooled WAL connections with `prepare_cached`.
#[derive(Clone)]
pub struct SqliteTaskStore {
    path: PathBuf,
    engine: Arc<SqliteEngine>,
}

impl std::fmt::Debug for SqliteTaskStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteTaskStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn task_schema_spec() -> SchemaSpec {
    SchemaSpec {
        schema_tag: TASK_SCHEMA_TAG,
        schema_mismatch_message: "database is not a task database",
        pre_wal_check: |connection| {
            let found = vyane_store::user_version(connection)?;
            if found > SCHEMA_VERSION {
                return Err(StoreError::UnsupportedSchema {
                    found,
                    supported: SCHEMA_VERSION,
                });
            }
            Ok(())
        },
        configure_connection: |_| Ok(()),
        migrate_and_validate: |connection, _path| {
            migrate_and_validate_task_schema(connection).map_err(to_store_error)
        },
        require_current_schema: |connection| {
            require_current_schema(connection).map_err(to_store_error)
        },
    }
}

pub(crate) fn to_store_error(error: TaskStoreError) -> StoreError {
    match error {
        TaskStoreError::InvalidInput(msg) => StoreError::InvalidInput(msg),
        TaskStoreError::UnsupportedSchema { found, supported } => {
            StoreError::UnsupportedSchema { found, supported }
        }
        TaskStoreError::CorruptData(msg) => StoreError::CorruptData(msg),
        TaskStoreError::Sqlite(err) => StoreError::Sqlite(err),
        TaskStoreError::Io(err) => StoreError::Io(err),
        other => StoreError::InvalidInput(other.to_string()),
    }
}

fn migrate_and_validate_task_schema(connection: &mut Connection) -> Result<bool> {
    let found = user_version(connection)?;
    if found > SCHEMA_VERSION {
        return Err(TaskStoreError::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == SCHEMA_VERSION {
        // Already at the current schema: verify every table/index definition in
        // one query against the pre-normalized v3 manifest without acquiring a
        // write lock or running an O(N) full-table foreign-key scan.
        validate_schema_v3_fast(connection)?;
        return Ok(false);
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found = user_version(&transaction)?;
    if found > SCHEMA_VERSION {
        return Err(TaskStoreError::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found == SCHEMA_VERSION {
        validate_schema_v3_fast(&transaction)?;
        transaction.commit()?;
        return Ok(false);
    }
    if found == 0 {
        require_empty_schema(&transaction)?;
        transaction.execute_batch(MIGRATION_0001)?;
        transaction.pragma_update(None, "user_version", 1_u32)?;
    }
    let found = user_version(&transaction)?;
    if found == 1 {
        validate_schema_version(&transaction, 1)?;
        migrate_v1_to_v2(&transaction)?;
    }
    let found = user_version(&transaction)?;
    if found == 2 {
        validate_schema_version(&transaction, 2)?;
        migrate_v2_to_v3(&transaction)?;
    }
    validate_schema_version(&transaction, SCHEMA_VERSION)?;
    transaction.commit()?;
    Ok(true)
}

type ExpectedSchemaEntry = (&'static str, &'static str, &'static str, String);

fn expected_schema_v3() -> &'static [ExpectedSchemaEntry] {
    static MANIFEST: OnceLock<Vec<ExpectedSchemaEntry>> = OnceLock::new();
    MANIFEST.get_or_init(|| {
        let mut entries = SCHEMA_OBJECTS_V3
            .iter()
            .map(|&(object_type, name, table_name)| {
                let raw = migration_schema_statement(SCHEMA_VERSION, object_type, name)
                    .expect("bundled v3 schema statement must exist");
                (object_type, name, table_name, normalize_schema_sql(&raw))
            })
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        entries
    })
}

fn validate_schema_v3_fast(connection: &Connection) -> Result<()> {
    let expected = expected_schema_v3();
    let mut statement = connection.prepare_cached(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema \
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    if actual.len() != expected.len() {
        return Err(TaskStoreError::CorruptData(
            "task schema contains missing or unexpected objects".into(),
        ));
    }
    for (
        (actual_type, actual_name, actual_table, actual_sql),
        (exp_type, exp_name, exp_table, exp_sql),
    ) in actual.iter().zip(expected.iter())
    {
        if actual_type != exp_type || actual_name != exp_name || actual_table != exp_table {
            return Err(TaskStoreError::CorruptData(
                "task schema contains missing or unexpected objects".into(),
            ));
        }
        let Some(actual_sql) = actual_sql else {
            return Err(TaskStoreError::CorruptData(format!(
                "task schema object `{actual_name}` has no defining SQL"
            )));
        };
        if normalize_schema_sql(actual_sql) != *exp_sql {
            return Err(TaskStoreError::CorruptData(format!(
                "task schema object `{actual_name}` does not match schema version {SCHEMA_VERSION}"
            )));
        }
    }
    Ok(())
}

impl SqliteTaskStore {
    /// Read an existing task without creating storage, migrating the schema,
    /// or changing the journal mode. An absent file or row returns None.
    pub fn get_readonly(path: &Path, owner: &str, id: &str) -> Result<Option<TaskRecord>> {
        validate_text("owner", owner, 256)?;
        validate_text("task id", id, 256)?;
        let spec = task_schema_spec();
        let row = SqliteEngine::read_readonly_without_create(
            path,
            spec.schema_tag,
            spec.schema_mismatch_message,
            |header| {
                if header.user_version > SCHEMA_VERSION {
                    return Err(StoreError::UnsupportedSchema {
                        found: header.user_version,
                        supported: SCHEMA_VERSION,
                    });
                }
                Ok(())
            },
            spec.require_current_schema,
            |db| {
                validate_schema_v3_fast(db)?;
                get_in_transaction(db, owner, id)
            },
        )?;
        Ok(row.flatten())
    }

    /// Open or create a task database and apply supported migrations.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let engine = SqliteEngine::open(&path, task_schema_spec(), EngineConfig::default())?;
        Ok(Self { path, engine })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    fn connection(&self) -> Result<vyane_store::ExclusiveConnectionGuard<'_>> {
        Ok(self.engine.exclusive_connection()?)
    }

    #[allow(clippy::too_many_arguments)]
    fn mutate<F>(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        event_kind: TaskEventKind,
        occurred_at: DateTime<Utc>,
        mutation: F,
    ) -> Result<TaskRecord>
    where
        F: FnOnce(&TaskRecord, &mut TaskRecord, DateTime<Utc>) -> Result<Option<String>>
            + Send
            + 'static,
    {
        validate_text("owner", owner, 256)?;
        let owner = owner.to_string();
        let id = id.to_string();
        self.engine.write(move |connection| {
            let before = get_in_transaction(connection, &owner, &id)?
                .ok_or_else(|| TaskStoreError::NotFound { id: id.clone() })?;
            ensure_cas(&before, expected_revision, expected_executor_epoch)?;
            let effective_at = std::cmp::max(occurred_at, before.updated_at);

            let mut after = before.clone();
            let actor = mutation(&before, &mut after, effective_at)?;
            after.revision = next_counter(before.revision, "revision")?;
            after.updated_at = effective_at;

            update_snapshot(connection, &before, &after)?;
            insert_event(
                connection,
                &after.owner,
                &after.id,
                after.revision,
                effective_at,
                event_kind,
                Some(before.state),
                after.state,
                actor.as_deref(),
                after.executor_epoch,
            )?;
            Ok(after)
        })
    }
}

impl TaskStore for SqliteTaskStore {
    fn create(&self, owner: &str, task: NewTask) -> Result<TaskRecord> {
        validate_text("owner", owner, 256)?;
        let mut task = task;
        task.created_at = normalize_timestamp(task.created_at)?;
        task.validate()?;
        let record = TaskRecord::from_new(owner.to_string(), task);
        let owner = owner.to_string();
        self.engine.write(move |connection| {
            if get_in_transaction(connection, &owner, &record.id)?.is_some() {
                return Err(TaskStoreError::AlreadyExists {
                    id: record.id.clone(),
                });
            }
            insert_snapshot(connection, &record)?;
            insert_event(
                connection,
                &owner,
                &record.id,
                record.revision,
                record.created_at,
                TaskEventKind::Created,
                None,
                record.state,
                None,
                record.executor_epoch,
            )?;
            Ok(record)
        })
    }

    fn get(&self, owner: &str, id: &str) -> Result<Option<TaskRecord>> {
        validate_text("owner", owner, 256)?;
        self.engine
            .read(|connection| get_in_connection(connection, owner, id))
    }

    fn list(&self, owner: &str, query: &TaskQuery) -> Result<TaskPage> {
        validate_text("owner", owner, 256)?;
        query.validate()?;
        self.engine.read(|connection| {
            let transaction = read_transaction(connection)?;
            let mut clauses = Vec::new();
            let mut values = Vec::<Value>::new();

            clauses.push("owner = ?".to_string());
            values.push(Value::Text(owner.to_string()));
            if !query.kinds.is_empty() {
                let placeholders = std::iter::repeat_n("?", query.kinds.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                clauses.push(format!("kind IN ({placeholders})"));
                values.extend(
                    query
                        .kinds
                        .iter()
                        .map(|kind| Value::Text(kind.as_str().to_string())),
                );
            }
            if !query.origins.is_empty() {
                let placeholders = std::iter::repeat_n("?", query.origins.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                clauses.push(format!("origin IN ({placeholders})"));
                values.extend(
                    query
                        .origins
                        .iter()
                        .map(|origin| Value::Text(origin.as_str().to_string())),
                );
            }
            if !query.states.is_empty() {
                let placeholders = std::iter::repeat_n("?", query.states.len())
                    .collect::<Vec<_>>()
                    .join(", ");
                clauses.push(format!("state IN ({placeholders})"));
                values.extend(
                    query
                        .states
                        .iter()
                        .map(|state| Value::Text(state.as_str().to_string())),
                );
            }
            if let Some(cursor) = &query.cursor {
                clauses.push("(created_at_ms < ? OR (created_at_ms = ? AND id < ?))".to_string());
                let timestamp = cursor.created_at.timestamp_millis();
                values.push(Value::Integer(timestamp));
                values.push(Value::Integer(timestamp));
                values.push(Value::Text(cursor.id.clone()));
            }

            let where_clause = if clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", clauses.join(" AND "))
            };
            let fetch_limit = query.limit.saturating_add(1);
            values.push(Value::Integer(usize_to_i64(fetch_limit, "query limit")?));
            let sql = format!(
                "SELECT {TASK_COLUMNS} FROM tasks{where_clause} \
                 ORDER BY created_at_ms DESC, id DESC LIMIT ?"
            );
            let mut items = {
                let mut statement = transaction.prepare_cached(&sql)?;
                let rows = statement.query_map(params_from_iter(values), row_to_task)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            // The task rows are already loaded. A settlement that commits before
            // the persistence read must not be paired with those rows.
            #[cfg(test)]
            if !items.is_empty() {
                pause_between_task_and_persistence_reads();
            }
            attach_persistence(&transaction, &mut items)?;

            let has_more = items.len() > query.limit;
            if has_more {
                items.pop();
            }
            let next_cursor = if has_more {
                items.last().map(|last| TaskCursor {
                    created_at: last.created_at,
                    id: last.id.clone(),
                })
            } else {
                None
            };

            transaction.commit()?;
            Ok(TaskPage { items, next_cursor })
        })
    }

    fn events(&self, owner: &str, id: &str) -> Result<Vec<TaskEvent>> {
        validate_text("owner", owner, 256)?;
        self.engine.read(|connection| {
            let transaction = read_transaction(connection)?;
            if get_in_transaction(&transaction, owner, id)?.is_none() {
                return Err(TaskStoreError::NotFound { id: id.to_string() });
            }
            let events = {
                let mut statement = transaction.prepare_cached(SELECT_EVENTS_BY_TASK_SQL)?;
                let rows = statement.query_map(params![owner, id], row_to_event)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            transaction.commit()?;
            Ok(events)
        })
    }

    fn attach_controller(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        controller: ControllerRef,
        lease: Option<Lease>,
        at: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let at = normalize_timestamp(at)?;
        let controller = normalize_controller(controller)?;
        let lease = lease.map(normalize_lease).transpose()?;
        controller.validate()?;
        self.mutate(
            owner,
            id,
            expected_revision,
            expected_executor_epoch,
            TaskEventKind::ControllerAttached,
            at,
            move |before, after, effective_at| {
                require_state(before, "attach a controller to", &[TaskState::Queued])?;
                if let Some(value) = &lease {
                    value.validate_after(effective_at)?;
                }
                after.state = TaskState::Running;
                after.started_at = Some(effective_at);
                after.executor_epoch = next_counter(before.executor_epoch, "executor epoch")?;
                after.controller = Some(controller.clone());
                after.lease = lease;
                Ok(Some(controller.actor()))
            },
        )
    }

    fn request_cancel(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        at: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let at = normalize_timestamp(at)?;
        self.mutate(
            owner,
            id,
            expected_revision,
            expected_executor_epoch,
            TaskEventKind::CancelRequested,
            at,
            move |before, after, effective_at| match before.state {
                TaskState::Queued => {
                    after.state = TaskState::Cancelled;
                    after.finished_at = Some(effective_at);
                    after.failure_code = Some(FailureCode::Cancelled);
                    after.lease = None;
                    Ok(None)
                }
                TaskState::Running => {
                    after.state = TaskState::Cancelling;
                    Ok(None)
                }
                _ => Err(TaskStoreError::InvalidState {
                    id: before.id.clone(),
                    operation: "request cancellation of",
                    state: before.state,
                }),
            },
        )
    }

    fn settle(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        settlement: TaskSettlement,
        at: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let at = normalize_timestamp(at)?;
        settlement.validate()?;
        validate_text("owner", owner, 256)?;
        let owner = owner.to_string();
        let id = id.to_string();
        self.engine.write(move |connection| {
            let before = get_in_transaction(connection, &owner, &id)?
                .ok_or_else(|| TaskStoreError::NotFound { id: id.clone() })?;
            if before.state.is_terminal() {
                let (state, failure_code, ledger_run_id) = settlement.parts();
                let exact_result = before.state == state
                    && before.failure_code == failure_code
                    && before.ledger_run_id.as_deref() == ledger_run_id
                    && before.persistence == settlement.persistence();
                let current_or_commit_retry = expected_revision == before.revision
                    || expected_revision.checked_add(1) == Some(before.revision);
                if exact_result
                    && expected_executor_epoch == before.executor_epoch
                    && current_or_commit_retry
                {
                    return Ok(before);
                }
                ensure_cas(&before, expected_revision, expected_executor_epoch)?;
                return Err(TaskStoreError::InvalidState {
                    id: before.id,
                    operation: "settle",
                    state: before.state,
                });
            }
            ensure_cas(&before, expected_revision, expected_executor_epoch)?;
            let effective_at = std::cmp::max(at, before.updated_at);
            let (state, failure_code, ledger_run_id) = settlement.parts();
            let allowed = match before.state {
                TaskState::Queued => matches!(state, TaskState::Failed | TaskState::Cancelled),
                TaskState::Running | TaskState::Cancelling => true,
                _ => false,
            };
            if !allowed {
                return Err(TaskStoreError::InvalidState {
                    id: before.id,
                    operation: "settle",
                    state: before.state,
                });
            }
            if let Some(run_id) = ledger_run_id {
                validate_stored_text("ledger run id", run_id, 256)?;
            }
            let mut after = before.clone();
            after.state = state;
            after.finished_at = Some(effective_at);
            after.failure_code = failure_code;
            after.ledger_run_id = ledger_run_id.map(str::to_string);
            after.lease = None;
            after.persistence = settlement.persistence();
            after.revision = next_counter(before.revision, "revision")?;
            after.updated_at = effective_at;
            update_snapshot(connection, &before, &after)?;
            if let Some(persistence) = after.persistence {
                insert_persistence(connection, &after.owner, &after.id, persistence)?;
            }
            let actor = before.controller.as_ref().map(ControllerRef::actor);
            insert_event(
                connection,
                &owner,
                &id,
                after.revision,
                effective_at,
                TaskEventKind::Settled,
                Some(before.state),
                after.state,
                actor.as_deref(),
                after.executor_epoch,
            )?;
            Ok(after)
        })
    }

    fn interrupt(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        code: FailureCode,
        at: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let at = normalize_timestamp(at)?;
        if matches!(code, FailureCode::Cancelled | FailureCode::TimedOut) {
            return Err(TaskStoreError::InvalidInput(
                "interruption cannot use the cancelled or timed_out failure code".into(),
            ));
        }
        self.mutate(
            owner,
            id,
            expected_revision,
            expected_executor_epoch,
            TaskEventKind::Interrupted,
            at,
            move |before, after, effective_at| {
                require_state(
                    before,
                    "interrupt",
                    &[TaskState::Queued, TaskState::Running, TaskState::Cancelling],
                )?;
                after.state = TaskState::Interrupted;
                after.finished_at = Some(effective_at);
                after.failure_code = Some(code);
                after.lease = None;
                Ok(before.controller.as_ref().map(ControllerRef::actor))
            },
        )
    }

    fn attach_interrupted_ledger_run_id(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        ledger_run_id: &str,
    ) -> Result<TaskRecord> {
        validate_text("owner", owner, 256)?;
        validate_stored_text("ledger run id", ledger_run_id, 256)?;
        let owner = owner.to_string();
        let id = id.to_string();
        let ledger_run_id = ledger_run_id.to_string();
        self.engine.write(move |connection| {
            let before = get_in_transaction(connection, &owner, &id)?
                .ok_or_else(|| TaskStoreError::NotFound { id: id.clone() })?;
            if before.state != TaskState::Interrupted {
                return Err(TaskStoreError::InvalidState {
                    id: before.id,
                    operation: "attach interrupted ledger run id to",
                    state: before.state,
                });
            }
            ensure_cas(&before, expected_revision, expected_executor_epoch)?;
            if before.ledger_run_id.as_deref() == Some(ledger_run_id.as_str()) {
                return Ok(before);
            }
            if before.ledger_run_id.is_some() {
                return Err(TaskStoreError::InvalidState {
                    id: before.id,
                    operation: "overwrite ledger run id on",
                    state: before.state,
                });
            }
            let mut after = before.clone();
            after.ledger_run_id = Some(ledger_run_id);
            update_snapshot(connection, &before, &after)?;
            Ok(after)
        })
    }

    fn claim_expired(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        controller: ControllerRef,
        lease: Lease,
        now: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let now = normalize_timestamp(now)?;
        let controller = normalize_controller(controller)?;
        let lease = normalize_lease(lease)?;
        controller.validate()?;
        self.mutate(
            owner,
            id,
            expected_revision,
            expected_executor_epoch,
            TaskEventKind::LeaseClaimed,
            now,
            move |before, after, effective_at| {
                require_state(
                    before,
                    "claim",
                    &[TaskState::Running, TaskState::Cancelling],
                )?;
                let Some(current_lease) = &before.lease else {
                    return Err(TaskStoreError::LeaseNotExpired {
                        id: before.id.clone(),
                    });
                };
                if current_lease.expires_at > effective_at {
                    return Err(TaskStoreError::LeaseNotExpired {
                        id: before.id.clone(),
                    });
                }
                lease.validate_after(effective_at)?;
                after.executor_epoch = next_counter(before.executor_epoch, "executor epoch")?;
                after.controller = Some(controller);
                after.lease = Some(lease.clone());
                Ok(Some(lease.owner.clone()))
            },
        )
    }

    fn renew_lease(
        &self,
        owner: &str,
        id: &str,
        expected_revision: u64,
        expected_executor_epoch: u64,
        lease_owner: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<TaskRecord> {
        let now = normalize_timestamp(now)?;
        let expires_at = normalize_timestamp(expires_at)?;
        let lease_owner = lease_owner.to_string();
        let replacement = Lease {
            owner: lease_owner.clone(),
            expires_at,
        };
        self.mutate(
            owner,
            id,
            expected_revision,
            expected_executor_epoch,
            TaskEventKind::LeaseRenewed,
            now,
            move |before, after, effective_at| {
                require_state(
                    before,
                    "renew the lease for",
                    &[TaskState::Running, TaskState::Cancelling],
                )?;
                let Some(current) = &before.lease else {
                    return Err(TaskStoreError::LeaseOwnerMismatch {
                        id: before.id.clone(),
                        expected: lease_owner,
                        actual: "<none>".to_string(),
                    });
                };
                if current.owner != lease_owner {
                    return Err(TaskStoreError::LeaseOwnerMismatch {
                        id: before.id.clone(),
                        expected: lease_owner,
                        actual: current.owner.clone(),
                    });
                }
                if current.expires_at <= effective_at {
                    return Err(TaskStoreError::LeaseAlreadyExpired {
                        id: before.id.clone(),
                    });
                }
                replacement.validate_after(effective_at)?;
                if expires_at <= current.expires_at {
                    return Err(TaskStoreError::InvalidInput(
                        "renewed lease expiry must advance beyond the current expiry".into(),
                    ));
                }
                after.lease = Some(replacement);
                Ok(Some(lease_owner))
            },
        )
    }
}

fn read_transaction(connection: &mut Connection) -> Result<Transaction<'_>> {
    // Deferred so a writer can commit while this snapshot is open. The task
    // row and its persistence row still share the snapshot from the first read.
    connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(Into::into)
}

#[cfg(test)]
fn write_transaction(connection: &mut Connection) -> Result<Transaction<'_>> {
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // The connection-level check happens before this process owns SQLite's
    // writer lock. A newer process can migrate in that gap, so user_version
    // must be checked again after BEGIN IMMEDIATE has serialized all writers.
    require_current_schema(&transaction)?;
    Ok(transaction)
}

fn require_current_schema(connection: &Connection) -> Result<()> {
    let found = user_version(connection)?;
    if found > SCHEMA_VERSION {
        return Err(TaskStoreError::UnsupportedSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found != SCHEMA_VERSION {
        return Err(TaskStoreError::CorruptData(format!(
            "task database schema is {found}, expected {SCHEMA_VERSION}"
        )));
    }
    Ok(())
}

fn validate_schema_version(connection: &Connection, version: u32) -> Result<()> {
    let objects = match version {
        1 => SCHEMA_OBJECTS_V1,
        2 => SCHEMA_OBJECTS_V2,
        3 => SCHEMA_OBJECTS_V3,
        _ => {
            return Err(TaskStoreError::CorruptData(format!(
                "no schema manifest exists for task schema version {version}"
            )));
        }
    };
    for &(object_type, name, table_name) in objects {
        validate_schema_object(connection, version, object_type, name, table_name)?;
    }
    validate_object_manifest(connection, objects)?;
    validate_schema_columns(connection, version)?;
    let foreign_key_errors: i64 =
        connection.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_errors != 0 {
        return Err(TaskStoreError::CorruptData(
            "task schema contains invalid foreign-key relationships".into(),
        ));
    }
    Ok(())
}

fn validate_schema_columns(connection: &Connection, version: u32) -> Result<()> {
    const TASK_V1: &[&str] = &[
        "id",
        "record_schema",
        "owner",
        "kind",
        "origin",
        "state",
        "task_digest",
        "target_key",
        "created_at_ms",
        "started_at_ms",
        "updated_at_ms",
        "finished_at_ms",
        "revision",
        "executor_epoch",
        "controller_kind",
        "controller_instance_id",
        "controller_pid",
        "controller_pgid",
        "controller_started_at_ms",
        "controller_birth_fingerprint",
        "lease_owner",
        "lease_expires_at_ms",
        "ledger_run_id",
        "failure_code",
    ];
    const TASK_V2: &[&str] = &[
        "owner",
        "id",
        "record_schema",
        "kind",
        "origin",
        "state",
        "task_digest",
        "target_key",
        "created_at_ms",
        "started_at_ms",
        "updated_at_ms",
        "finished_at_ms",
        "revision",
        "executor_epoch",
        "controller_kind",
        "controller_instance_id",
        "controller_pid",
        "controller_pgid",
        "controller_started_at_ms",
        "controller_birth_fingerprint",
        "lease_owner",
        "lease_expires_at_ms",
        "ledger_run_id",
        "failure_code",
    ];
    const EVENT_V1: &[&str] = &[
        "sequence",
        "task_id",
        "revision",
        "occurred_at_ms",
        "kind",
        "from_state",
        "to_state",
        "actor_instance",
        "executor_epoch",
    ];
    const EVENT_V2: &[&str] = &[
        "sequence",
        "owner",
        "task_id",
        "revision",
        "occurred_at_ms",
        "kind",
        "from_state",
        "to_state",
        "actor_instance",
        "executor_epoch",
    ];
    let (tasks, events) = match version {
        1 => (TASK_V1, EVENT_V1),
        2 | 3 => (TASK_V2, EVENT_V2),
        _ => unreachable!("version manifest selected above"),
    };
    let mut tables = vec![("tasks", tasks), ("task_events", events)];
    if version == 3 {
        const PERSISTENCE_V3: &[&str] = &[
            "owner",
            "task_id",
            "ledger_state",
            "ledger_kind",
            "session_state",
            "session_kind",
        ];
        tables.push(("task_dispatch_persistence", PERSISTENCE_V3));
    }
    for (table, expected) in tables {
        let sql = format!("SELECT name FROM pragma_table_info('{table}') ORDER BY cid");
        let mut statement = connection.prepare(&sql)?;
        let actual = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if actual
            != expected
                .iter()
                .map(|value| (*value).to_string())
                .collect::<Vec<_>>()
        {
            return Err(TaskStoreError::CorruptData(format!(
                "task schema table `{table}` has unexpected columns"
            )));
        }
    }
    Ok(())
}

fn validate_schema_object(
    connection: &Connection,
    version: u32,
    expected_type: &str,
    name: &str,
    expected_table: &str,
) -> Result<()> {
    let actual = connection
        .query_row(
            "SELECT type, tbl_name, sql FROM sqlite_schema WHERE name = ?1",
            [name],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|error| {
            TaskStoreError::CorruptData(format!(
                "could not inspect task schema object `{name}`: {error}"
            ))
        })?
        .ok_or_else(|| {
            TaskStoreError::CorruptData(format!(
                "task schema is missing required {expected_type} `{name}`"
            ))
        })?;

    if actual.0 != expected_type || actual.1 != expected_table {
        return Err(TaskStoreError::CorruptData(format!(
            "task schema object `{name}` is {} for `{}`, expected {expected_type} for `{expected_table}`",
            actual.0, actual.1
        )));
    }
    let actual_sql = actual.2.ok_or_else(|| {
        TaskStoreError::CorruptData(format!("task schema object `{name}` has no defining SQL"))
    })?;
    let expected_sql = migration_schema_statement(version, expected_type, name)?;
    if normalize_schema_sql(&actual_sql) != normalize_schema_sql(&expected_sql) {
        return Err(TaskStoreError::CorruptData(format!(
            "task schema object `{name}` does not match schema version {version}"
        )));
    }
    Ok(())
}

fn migration_schema_statement(version: u32, object_type: &str, name: &str) -> Result<String> {
    let (migration, source_name) = match (version, name) {
        (1, _) => (MIGRATION_0001, name),
        (2, _) => (MIGRATION_0002, name),
        (3, "task_dispatch_persistence") => (MIGRATION_0003, name),
        (3, _) => (MIGRATION_0002, name),
        _ => {
            return Err(TaskStoreError::CorruptData(format!(
                "no bundled task schema exists for version {version}"
            )));
        }
    };
    let prefix = format!("CREATE {} {source_name}", object_type.to_ascii_uppercase());
    let statement = migration
        .split(';')
        .map(str::trim)
        .find(|statement| statement.starts_with(&prefix))
        .ok_or_else(|| {
            TaskStoreError::CorruptData(format!(
                "bundled schema is missing definition for `{name}`"
            ))
        })?;
    Ok(statement.to_string())
}

fn validate_object_manifest(connection: &Connection, objects: &[(&str, &str, &str)]) -> Result<()> {
    let mut statement = connection.prepare(
        "SELECT type, name, tbl_name FROM sqlite_schema \
         WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
    )?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut expected = objects
        .iter()
        .map(|(kind, name, table)| {
            (
                (*kind).to_string(),
                (*name).to_string(),
                (*table).to_string(),
            )
        })
        .collect::<Vec<_>>();
    expected.sort();
    if actual != expected {
        return Err(TaskStoreError::CorruptData(
            "task schema contains missing or unexpected objects".into(),
        ));
    }
    Ok(())
}

fn require_empty_schema(connection: &Connection) -> Result<()> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    if count != 0 {
        return Err(TaskStoreError::CorruptData(
            "unversioned task database contains schema objects".into(),
        ));
    }
    Ok(())
}

fn migrate_v1_to_v2(transaction: &Transaction<'_>) -> Result<()> {
    let source_tasks: i64 =
        transaction.query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))?;
    let source_events: i64 =
        transaction.query_row("SELECT COUNT(*) FROM task_events", [], |row| row.get(0))?;
    let source_max_sequence: Option<i64> =
        transaction.query_row("SELECT MAX(sequence) FROM task_events", [], |row| {
            row.get(0)
        })?;
    let source_sequence: Option<i64> = transaction
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'task_events'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| match error {
            rusqlite::Error::InvalidColumnType(..)
            | rusqlite::Error::FromSqlConversionFailure(..)
            | rusqlite::Error::IntegralValueOutOfRange(..) => {
                TaskStoreError::CorruptData("invalid task event sequence state".into())
            }
            other => TaskStoreError::Sqlite(other),
        })?;
    let invalid_sequences: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM task_events WHERE sequence <= 0",
        [],
        |row| row.get(0),
    )?;
    if source_sequence.is_some_and(|sequence| sequence < 0) || invalid_sequences != 0 {
        return Err(TaskStoreError::CorruptData(
            "task event sequence state is invalid".into(),
        ));
    }
    if source_max_sequence.is_some_and(|maximum| source_sequence.is_none_or(|seq| seq < maximum)) {
        return Err(TaskStoreError::CorruptData(
            "task event sequence state is behind stored events".into(),
        ));
    }
    transaction
        .execute_batch(MIGRATION_0002)
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(failure, _)
                if failure.code == ErrorCode::ConstraintViolation =>
            {
                TaskStoreError::CorruptData(
                    "task owner migration could not preserve stored data".into(),
                )
            }
            other => TaskStoreError::Sqlite(other),
        })?;
    if let Some(sequence) = source_sequence {
        let changed = transaction.execute(
            "UPDATE sqlite_sequence SET seq = ?1 WHERE name = 'task_events'",
            [sequence],
        )?;
        if changed == 0 {
            transaction.execute(
                "INSERT INTO sqlite_sequence(name, seq) VALUES ('task_events', ?1)",
                [sequence],
            )?;
        }
    }

    let target_tasks: i64 =
        transaction.query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))?;
    let target_events: i64 =
        transaction.query_row("SELECT COUNT(*) FROM task_events", [], |row| row.get(0))?;
    let target_max_sequence: Option<i64> =
        transaction.query_row("SELECT MAX(sequence) FROM task_events", [], |row| {
            row.get(0)
        })?;
    let orphaned: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM task_events e LEFT JOIN tasks t \
         ON t.owner = e.owner AND t.id = e.task_id WHERE t.id IS NULL",
        [],
        |row| row.get(0),
    )?;
    if source_tasks != target_tasks
        || source_events != target_events
        || source_max_sequence != target_max_sequence
        || orphaned != 0
    {
        return Err(TaskStoreError::CorruptData(
            "task owner migration did not preserve every task and event".into(),
        ));
    }
    let foreign_key_errors: i64 =
        transaction.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
            row.get(0)
        })?;
    if foreign_key_errors != 0 {
        return Err(TaskStoreError::CorruptData(
            "task owner migration failed foreign-key validation".into(),
        ));
    }
    let sequence_state: Option<i64> = transaction
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = 'task_events'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let stale_sequence_rows: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM sqlite_sequence WHERE name IN ('task_events_v1', 'task_events_v2')",
        [],
        |row| row.get(0),
    )?;
    if stale_sequence_rows != 0 || sequence_state.unwrap_or(0) != source_sequence.unwrap_or(0) {
        return Err(TaskStoreError::CorruptData(
            "task owner migration did not preserve event sequence state".into(),
        ));
    }
    validate_schema_version(transaction, 2)?;
    transaction.pragma_update(None, "user_version", 2_u32)?;
    Ok(())
}

fn migrate_v2_to_v3(transaction: &Transaction<'_>) -> Result<()> {
    let source_tasks: i64 =
        transaction.query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))?;
    transaction
        .execute_batch(MIGRATION_0003)
        .map_err(|error| match error {
            rusqlite::Error::SqliteFailure(failure, _)
                if failure.code == ErrorCode::ConstraintViolation =>
            {
                TaskStoreError::CorruptData(
                    "task persistence migration could not preserve stored data".into(),
                )
            }
            other => TaskStoreError::Sqlite(other),
        })?;
    let target_tasks: i64 =
        transaction.query_row("SELECT COUNT(*) FROM tasks", [], |row| row.get(0))?;
    let persistence_rows: i64 = transaction.query_row(
        "SELECT COUNT(*) FROM task_dispatch_persistence",
        [],
        |row| row.get(0),
    )?;
    if source_tasks != target_tasks || persistence_rows != 0 {
        return Err(TaskStoreError::CorruptData(
            "task persistence migration invented or dropped task rows".into(),
        ));
    }
    validate_schema_version(transaction, 3)?;
    transaction.pragma_update(None, "user_version", 3_u32)?;
    Ok(())
}

fn normalize_schema_sql(sql: &str) -> String {
    let mut normalized = String::with_capacity(sql.len());
    let mut characters = sql.chars().peekable();
    let mut quoted_until = None;
    while let Some(character) = characters.next() {
        if let Some(terminator) = quoted_until {
            normalized.push(character);
            if character == terminator {
                if characters.peek() == Some(&terminator) {
                    if let Some(escaped) = characters.next() {
                        normalized.push(escaped);
                    }
                } else {
                    quoted_until = None;
                }
            }
            continue;
        }
        match character {
            '\'' | '"' | '`' => {
                quoted_until = Some(character);
                normalized.push(character);
            }
            '[' => {
                quoted_until = Some(']');
                normalized.push(character);
            }
            ';' => {}
            value if value.is_ascii_whitespace() => {}
            value => normalized.push(value),
        }
    }
    normalized
}

pub(crate) fn normalize_timestamp(value: DateTime<Utc>) -> Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_millis(value.timestamp_millis()).ok_or_else(|| {
        TaskStoreError::InvalidInput("timestamp is outside SQLite millisecond range".into())
    })
}

fn normalize_controller(controller: ControllerRef) -> Result<ControllerRef> {
    match controller {
        ControllerRef::InProcess { instance_id } => Ok(ControllerRef::InProcess { instance_id }),
        ControllerRef::ProcessGroup {
            pid,
            pgid,
            started_at,
            birth_fingerprint,
        } => Ok(ControllerRef::ProcessGroup {
            pid,
            pgid,
            started_at: normalize_timestamp(started_at)?,
            birth_fingerprint,
        }),
    }
}

fn normalize_lease(lease: Lease) -> Result<Lease> {
    Ok(Lease {
        owner: lease.owner,
        expires_at: normalize_timestamp(lease.expires_at)?,
    })
}

pub(crate) fn user_version(connection: &Connection) -> Result<u32> {
    Ok(vyane_store::user_version(connection)?)
}

#[cfg(test)]
fn task_row(connection: &Connection, owner: &str, id: &str) -> Result<Option<TaskRecord>> {
    let mut statement = connection.prepare_cached(SELECT_TASK_BY_ID_SQL)?;
    Ok(statement
        .query_row(params![owner, id], row_to_task)
        .optional()?)
}

fn task_with_persistence_row(row: &Row<'_>) -> rusqlite::Result<TaskRecord> {
    let mut record = row_to_task(row)?;
    let has_persistence: Option<String> = row.get(24)?;
    if has_persistence.is_some() {
        let ledger_state: String = row.get(25)?;
        let ledger_kind: Option<String> = row.get(26)?;
        let session_state: String = row.get(27)?;
        let session_kind: Option<String> = row.get(28)?;
        let persistence = persistence_from_parts(
            &ledger_state,
            ledger_kind.as_deref(),
            &session_state,
            session_kind.as_deref(),
        )
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(25, Type::Text, Box::new(error))
        })?;
        record.persistence = Some(persistence);
    }
    validate_recorded_persistence(&record).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(25, Type::Text, Box::new(error))
    })?;
    Ok(record)
}

fn get_joined(connection: &Connection, owner: &str, id: &str) -> Result<Option<TaskRecord>> {
    let mut statement = connection.prepare_cached(SELECT_TASK_WITH_PERSISTENCE_SQL)?;
    Ok(statement
        .query_row(params![owner, id], task_with_persistence_row)
        .optional()?)
}

fn get_in_connection(
    connection: &mut Connection,
    owner: &str,
    id: &str,
) -> Result<Option<TaskRecord>> {
    #[cfg(test)]
    if has_task_persistence_read_gap_hook() {
        let transaction = read_transaction(connection)?;
        let record = task_row(&transaction, owner, id)?;
        // The task row is already loaded. A settlement that commits before the
        // persistence read must not be paired with that row.
        if record.is_some() {
            pause_between_task_and_persistence_reads();
        }
        let record = record
            .map(|record| finish_task(&transaction, record))
            .transpose()?;
        transaction.commit()?;
        return Ok(record);
    }
    // Single statement LEFT JOIN executes within one atomic WAL read snapshot
    // and avoids BEGIN/COMMIT plus a second query on every point read.
    get_joined(connection, owner, id)
}

fn get_in_transaction(
    connection: &Connection,
    owner: &str,
    id: &str,
) -> Result<Option<TaskRecord>> {
    get_joined(connection, owner, id)
}

#[cfg(test)]
thread_local! {
    static TASK_PERSISTENCE_READ_GAP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn has_task_persistence_read_gap_hook() -> bool {
    TASK_PERSISTENCE_READ_GAP.with(|slot| slot.borrow().is_some())
}

/// Test-only gap between the task-row read and the persistence read.
///
/// The hook runs on the reader thread, after the task row is in memory and
/// before persistence is loaded. Production builds do not call it.
#[cfg(test)]
fn pause_between_task_and_persistence_reads() {
    let hook = TASK_PERSISTENCE_READ_GAP.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn set_task_persistence_read_gap_hook(hook: impl FnOnce() + 'static) {
    TASK_PERSISTENCE_READ_GAP.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
fn clear_task_persistence_read_gap_hook() {
    TASK_PERSISTENCE_READ_GAP.with(|slot| {
        slot.borrow_mut().take();
    });
}

#[cfg(test)]
fn finish_task(connection: &Connection, mut record: TaskRecord) -> Result<TaskRecord> {
    record.persistence = load_persistence(connection, &record.owner, &record.id)?;
    validate_recorded_persistence(&record)?;
    Ok(record)
}

fn attach_persistence(connection: &Connection, records: &mut [TaskRecord]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let owner = records[0].owner.clone();
    let mut sql = String::from(
        "SELECT task_id, ledger_state, ledger_kind, session_state, session_kind \
         FROM task_dispatch_persistence WHERE owner = ? AND task_id IN (",
    );
    for index in 0..records.len() {
        if index > 0 {
            sql.push_str(", ");
        }
        sql.push('?');
    }
    sql.push(')');
    let mut values = Vec::with_capacity(records.len() + 1);
    values.push(Value::Text(owner));
    values.extend(records.iter().map(|record| Value::Text(record.id.clone())));
    let mut statement = connection.prepare_cached(&sql)?;
    let rows = statement.query_map(params_from_iter(values), persistence_row)?;
    let mut by_id = std::collections::HashMap::new();
    for row in rows {
        let (id, persistence) = row?;
        if by_id.insert(id, persistence).is_some() {
            return Err(TaskStoreError::CorruptData(
                "task persistence row is duplicated".into(),
            ));
        }
    }
    for record in records.iter_mut() {
        record.persistence = by_id.remove(&record.id);
        validate_recorded_persistence(record)?;
    }
    Ok(())
}

#[cfg(test)]
fn load_persistence(
    connection: &Connection,
    owner: &str,
    id: &str,
) -> Result<Option<TaskDispatchPersistence>> {
    let mut statement = connection.prepare_cached(SELECT_PERSISTENCE_BY_ID_SQL)?;
    statement
        .query_row(params![owner, id], |row| {
            let ledger_state: String = row.get(0)?;
            let ledger_kind: Option<String> = row.get(1)?;
            let session_state: String = row.get(2)?;
            let session_kind: Option<String> = row.get(3)?;
            Ok((ledger_state, ledger_kind, session_state, session_kind))
        })
        .optional()?
        .map(|(ledger_state, ledger_kind, session_state, session_kind)| {
            persistence_from_parts(
                &ledger_state,
                ledger_kind.as_deref(),
                &session_state,
                session_kind.as_deref(),
            )
        })
        .transpose()
}

fn persistence_row(row: &Row<'_>) -> rusqlite::Result<(String, TaskDispatchPersistence)> {
    let id: String = row.get(0)?;
    let ledger_state: String = row.get(1)?;
    let ledger_kind: Option<String> = row.get(2)?;
    let session_state: String = row.get(3)?;
    let session_kind: Option<String> = row.get(4)?;
    let persistence = persistence_from_parts(
        &ledger_state,
        ledger_kind.as_deref(),
        &session_state,
        session_kind.as_deref(),
    )
    .map_err(|error| data_error(1, Type::Text, error.to_string()))?;
    Ok((id, persistence))
}

fn persistence_from_parts(
    ledger_state: &str,
    ledger_kind: Option<&str>,
    session_state: &str,
    session_kind: Option<&str>,
) -> Result<TaskDispatchPersistence> {
    Ok(TaskDispatchPersistence {
        ledger: TaskPersistenceStep::from_stored(ledger_state, ledger_kind)?,
        session: TaskPersistenceStep::from_stored(session_state, session_kind)?,
    })
}

fn validate_recorded_persistence(record: &TaskRecord) -> Result<()> {
    if record.persistence.is_none() {
        return Ok(());
    }
    if matches!(
        record.state,
        TaskState::Succeeded | TaskState::Failed | TaskState::TimedOut | TaskState::Cancelled
    ) {
        Ok(())
    } else {
        Err(TaskStoreError::CorruptData(
            "task persistence is recorded on a non-settled task".into(),
        ))
    }
}

fn insert_persistence(
    connection: &Connection,
    owner: &str,
    id: &str,
    persistence: TaskDispatchPersistence,
) -> Result<()> {
    let (ledger_state, ledger_kind) = persistence.ledger.stored_parts()?;
    let (session_state, session_kind) = persistence.session.stored_parts()?;
    let mut statement = connection.prepare_cached(INSERT_PERSISTENCE_SQL)?;
    statement
        .execute(params![
            owner,
            id,
            ledger_state,
            ledger_kind,
            session_state,
            session_kind
        ])
        .map_err(persistence_write_error)?;
    Ok(())
}

fn persistence_write_error(error: rusqlite::Error) -> TaskStoreError {
    match error {
        // The engine message can carry free-form failure text. Keep the
        // SQLite error code and drop that text.
        rusqlite::Error::SqliteFailure(failure, _) => {
            TaskStoreError::Sqlite(rusqlite::Error::SqliteFailure(failure, None))
        }
        other => other.into(),
    }
}

fn insert_snapshot(connection: &Connection, record: &TaskRecord) -> Result<()> {
    let controller = ControllerColumns::from(record.controller.as_ref());
    let mut statement = connection.prepare_cached(INSERT_TASK_SQL)?;
    statement.execute(params![
        record.id,
        i64::from(RECORD_SCHEMA),
        record.owner,
        record.kind.as_str(),
        record.origin.as_str(),
        record.state.as_str(),
        record.task_digest,
        record.target_key,
        record.created_at.timestamp_millis(),
        record.started_at.map(|value| value.timestamp_millis()),
        record.updated_at.timestamp_millis(),
        record.finished_at.map(|value| value.timestamp_millis()),
        u64_to_i64(record.revision, "revision")?,
        u64_to_i64(record.executor_epoch, "executor epoch")?,
        controller.kind,
        controller.instance_id,
        controller.pid,
        controller.pgid,
        controller.started_at_ms,
        controller.birth_fingerprint,
        record.lease.as_ref().map(|value| value.owner.as_str()),
        record
            .lease
            .as_ref()
            .map(|value| value.expires_at.timestamp_millis()),
        record.ledger_run_id,
        record.failure_code.map(FailureCode::as_str),
    ])?;
    Ok(())
}

fn update_snapshot(connection: &Connection, before: &TaskRecord, after: &TaskRecord) -> Result<()> {
    let controller = ControllerColumns::from(after.controller.as_ref());
    let mut statement = connection.prepare_cached(UPDATE_TASK_SQL)?;
    let changed = statement.execute(params![
        after.state.as_str(),
        after.started_at.map(|value| value.timestamp_millis()),
        after.updated_at.timestamp_millis(),
        after.finished_at.map(|value| value.timestamp_millis()),
        u64_to_i64(after.revision, "revision")?,
        u64_to_i64(after.executor_epoch, "executor epoch")?,
        controller.kind,
        controller.instance_id,
        controller.pid,
        controller.pgid,
        controller.started_at_ms,
        controller.birth_fingerprint,
        after.lease.as_ref().map(|value| value.owner.as_str()),
        after
            .lease
            .as_ref()
            .map(|value| value.expires_at.timestamp_millis()),
        after.ledger_run_id,
        after.failure_code.map(FailureCode::as_str),
        before.owner,
        before.id,
        u64_to_i64(before.revision, "revision")?,
        u64_to_i64(before.executor_epoch, "executor epoch")?,
    ])?;
    if changed != 1 {
        return Err(TaskStoreError::Conflict {
            id: before.id.clone(),
            expected_revision: before.revision,
            actual_revision: after.revision,
            expected_executor_epoch: before.executor_epoch,
            actual_executor_epoch: after.executor_epoch,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn insert_event(
    connection: &Connection,
    owner: &str,
    task_id: &str,
    revision: u64,
    occurred_at: DateTime<Utc>,
    kind: TaskEventKind,
    from_state: Option<TaskState>,
    to_state: TaskState,
    actor_instance: Option<&str>,
    executor_epoch: u64,
) -> Result<()> {
    let mut statement = connection.prepare_cached(INSERT_EVENT_SQL)?;
    statement.execute(params![
        owner,
        task_id,
        u64_to_i64(revision, "revision")?,
        occurred_at.timestamp_millis(),
        kind.as_str(),
        from_state.map(TaskState::as_str),
        to_state.as_str(),
        actor_instance,
        u64_to_i64(executor_epoch, "executor epoch")?,
    ])?;
    Ok(())
}

fn row_to_task(row: &Row<'_>) -> rusqlite::Result<TaskRecord> {
    let record_schema: i64 = stored_column(row, 1, "record_schema", Type::Integer)?;
    if record_schema != i64::from(RECORD_SCHEMA) {
        return Err(data_error(
            1,
            Type::Integer,
            format!("unsupported task record schema {record_schema}"),
        ));
    }

    let controller_kind: Option<String> = stored_column(row, 14, "controller_kind", Type::Text)?;
    let controller = match controller_kind.as_deref() {
        None => None,
        Some("in_process") => Some(ControllerRef::InProcess {
            instance_id: required_column(row, 15, "controller_instance_id", Type::Text)?,
        }),
        Some("process_group") => Some(ControllerRef::ProcessGroup {
            pid: i32_column(row, 16, "controller_pid")?,
            pgid: i32_column(row, 17, "controller_pgid")?,
            started_at: timestamp_column(row, 18, "controller_started_at_ms")?,
            birth_fingerprint: stored_column(row, 19, "controller_birth_fingerprint", Type::Text)?,
        }),
        Some(other) => {
            return Err(data_error(
                14,
                Type::Text,
                format!("unknown controller kind `{other}`"),
            ));
        }
    };

    let lease_owner: Option<String> = stored_column(row, 20, "lease_owner", Type::Text)?;
    let lease_expires_at_ms: Option<i64> =
        stored_column(row, 21, "lease_expires_at_ms", Type::Integer)?;
    let lease = match (lease_owner, lease_expires_at_ms) {
        (None, None) => None,
        (Some(owner), Some(expires_at_ms)) => Some(Lease {
            owner,
            expires_at: timestamp_from_millis(21, expires_at_ms)?,
        }),
        _ => {
            return Err(data_error(
                20,
                Type::Text,
                "lease owner and expiry must either both be set or both be null".into(),
            ));
        }
    };

    let failure_raw: Option<String> = stored_column(row, 23, "failure_code", Type::Text)?;
    let kind = stored_column::<String>(row, 3, "kind", Type::Text)?;
    let origin = stored_column::<String>(row, 4, "origin", Type::Text)?;
    let state = stored_column::<String>(row, 5, "state", Type::Text)?;
    let record = TaskRecord {
        id: stored_column(row, 0, "id", Type::Text)?,
        owner: stored_column(row, 2, "owner", Type::Text)?,
        kind: parse_column(&kind, 3)?,
        origin: parse_column(&origin, 4)?,
        state: parse_column(&state, 5)?,
        task_digest: stored_column(row, 6, "task_digest", Type::Text)?,
        target_key: stored_column(row, 7, "target_key", Type::Text)?,
        created_at: timestamp_column(row, 8, "created_at_ms")?,
        started_at: optional_timestamp_column(row, 9, "started_at_ms")?,
        updated_at: timestamp_column(row, 10, "updated_at_ms")?,
        finished_at: optional_timestamp_column(row, 11, "finished_at_ms")?,
        revision: u64_column(row, 12, "revision")?,
        executor_epoch: u64_column(row, 13, "executor_epoch")?,
        controller,
        lease,
        ledger_run_id: stored_column(row, 22, "ledger_run_id", Type::Text)?,
        failure_code: failure_raw
            .as_deref()
            .map(|value| parse_column(value, 23))
            .transpose()?,
        persistence: None,
    };
    validate_stored_task(&record).map_err(|message| data_error(0, Type::Text, message))?;
    Ok(record)
}

fn row_to_event(row: &Row<'_>) -> rusqlite::Result<TaskEvent> {
    let event_kind = stored_column::<String>(row, 5, "kind", Type::Text)?;
    let from_state: Option<String> = stored_column(row, 6, "from_state", Type::Text)?;
    let to_state = stored_column::<String>(row, 7, "to_state", Type::Text)?;
    let event = TaskEvent {
        sequence: u64_column(row, 0, "sequence")?,
        owner: stored_column(row, 1, "owner", Type::Text)?,
        task_id: stored_column(row, 2, "task_id", Type::Text)?,
        revision: u64_column(row, 3, "revision")?,
        occurred_at: timestamp_column(row, 4, "occurred_at_ms")?,
        kind: parse_column(&event_kind, 5)?,
        from_state: from_state
            .as_deref()
            .map(|value| parse_column(value, 6))
            .transpose()?,
        to_state: parse_column(&to_state, 7)?,
        actor_instance: stored_column(row, 8, "actor_instance", Type::Text)?,
        executor_epoch: u64_column(row, 9, "executor_epoch")?,
    };
    validate_stored_event(&event).map_err(|message| data_error(1, Type::Text, message))?;
    Ok(event)
}

struct ControllerColumns<'a> {
    kind: Option<&'static str>,
    instance_id: Option<&'a str>,
    pid: Option<i64>,
    pgid: Option<i64>,
    started_at_ms: Option<i64>,
    birth_fingerprint: Option<&'a str>,
}

impl<'a> From<Option<&'a ControllerRef>> for ControllerColumns<'a> {
    fn from(value: Option<&'a ControllerRef>) -> Self {
        match value {
            None => Self {
                kind: None,
                instance_id: None,
                pid: None,
                pgid: None,
                started_at_ms: None,
                birth_fingerprint: None,
            },
            Some(ControllerRef::InProcess { instance_id }) => Self {
                kind: Some("in_process"),
                instance_id: Some(instance_id),
                pid: None,
                pgid: None,
                started_at_ms: None,
                birth_fingerprint: None,
            },
            Some(ControllerRef::ProcessGroup {
                pid,
                pgid,
                started_at,
                birth_fingerprint,
            }) => Self {
                kind: Some("process_group"),
                instance_id: None,
                pid: Some(i64::from(*pid)),
                pgid: Some(i64::from(*pgid)),
                started_at_ms: Some(started_at.timestamp_millis()),
                birth_fingerprint: birth_fingerprint.as_deref(),
            },
        }
    }
}

fn ensure_cas(record: &TaskRecord, expected_revision: u64, expected_epoch: u64) -> Result<()> {
    if record.revision != expected_revision || record.executor_epoch != expected_epoch {
        return Err(TaskStoreError::Conflict {
            id: record.id.clone(),
            expected_revision,
            actual_revision: record.revision,
            expected_executor_epoch: expected_epoch,
            actual_executor_epoch: record.executor_epoch,
        });
    }
    Ok(())
}

fn require_state(
    record: &TaskRecord,
    operation: &'static str,
    allowed: &[TaskState],
) -> Result<()> {
    if allowed.contains(&record.state) {
        Ok(())
    } else {
        Err(TaskStoreError::InvalidState {
            id: record.id.clone(),
            operation,
            state: record.state,
        })
    }
}

fn next_counter(value: u64, field: &str) -> Result<u64> {
    value
        .checked_add(1)
        .ok_or_else(|| TaskStoreError::CorruptData(format!("{field} overflow")))
}

fn u64_to_i64(value: u64, field: &str) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| TaskStoreError::CorruptData(format!("{field} exceeds SQLite INTEGER")))
}

fn usize_to_i64(value: usize, field: &str) -> Result<i64> {
    i64::try_from(value).map_err(|_| TaskStoreError::InvalidInput(format!("{field} is too large")))
}

fn validate_stored_text(field: &str, value: &str, max_len: usize) -> Result<()> {
    if value.trim().is_empty() || value.len() > max_len || value.contains('\0') {
        return Err(TaskStoreError::InvalidInput(format!(
            "{field} is empty, oversized, or contains NUL"
        )));
    }
    Ok(())
}

fn validate_stored_task(record: &TaskRecord) -> std::result::Result<(), String> {
    validate_text("task id", &record.id, 256).map_err(|error| error.to_string())?;
    validate_text("owner", &record.owner, 256).map_err(|error| error.to_string())?;
    validate_task_digest(&record.task_digest).map_err(|error| error.to_string())?;
    validate_text("target key", &record.target_key, 512).map_err(|error| error.to_string())?;
    if let Some(controller) = &record.controller {
        controller.validate().map_err(|error| error.to_string())?;
    }
    if let Some(lease) = &record.lease {
        validate_text("lease owner", &lease.owner, 256).map_err(|error| error.to_string())?;
    }
    if let Some(run_id) = &record.ledger_run_id {
        validate_text("ledger run id", run_id, 256).map_err(|error| error.to_string())?;
    }

    if record.updated_at < record.created_at {
        return Err("task updated_at precedes created_at".into());
    }
    if record.started_at.is_some() != record.controller.is_some() {
        return Err(
            "task controller and started_at must either both be set or both be null".into(),
        );
    }
    if let Some(started_at) = record.started_at
        && (started_at < record.created_at || started_at > record.updated_at)
    {
        return Err("task started_at is outside created_at..=updated_at".into());
    }
    if record.controller.is_some() != (record.executor_epoch > 0) {
        return Err("task controller presence does not match executor epoch ownership".into());
    }

    if record.state == TaskState::Queued {
        if record.revision != 0 {
            return Err("queued task must have revision zero".into());
        }
    } else if record.revision == 0 {
        return Err("non-queued task must have a positive revision".into());
    }

    if record.state.is_terminal() {
        let finished_at = record
            .finished_at
            .ok_or_else(|| "terminal task has no finished_at".to_string())?;
        if finished_at != record.updated_at {
            return Err("terminal task finished_at must equal updated_at".into());
        }
        if record.lease.is_some() {
            return Err("terminal task must not retain a lease".into());
        }
    } else if record.finished_at.is_some() {
        return Err("non-terminal task must not have finished_at".into());
    }

    let has_controller = record.controller.is_some();
    match record.state {
        TaskState::Queued => {
            if has_controller || record.lease.is_some() {
                return Err("queued task must not have a controller or lease".into());
            }
        }
        TaskState::Running | TaskState::Cancelling => {
            if !has_controller {
                return Err("active task must have a controller".into());
            }
        }
        TaskState::Succeeded | TaskState::TimedOut => {
            if !has_controller {
                return Err("succeeded or timed-out task must have a controller".into());
            }
        }
        TaskState::Failed | TaskState::Cancelled | TaskState::Interrupted => {}
    }

    match record.state {
        TaskState::Queued | TaskState::Running | TaskState::Cancelling | TaskState::Succeeded => {
            if record.failure_code.is_some() {
                return Err("task state must not carry a failure code".into());
            }
        }
        TaskState::Failed => {
            if record.failure_code.is_none()
                || matches!(
                    record.failure_code,
                    Some(FailureCode::Cancelled | FailureCode::TimedOut)
                )
            {
                return Err("failed task has an invalid failure code".into());
            }
        }
        TaskState::TimedOut => {
            if record.failure_code != Some(FailureCode::TimedOut) {
                return Err("timed-out task must carry timed_out failure code".into());
            }
        }
        TaskState::Cancelled => {
            if record.failure_code != Some(FailureCode::Cancelled) {
                return Err("cancelled task must carry cancelled failure code".into());
            }
        }
        TaskState::Interrupted => {
            if record.failure_code.is_none()
                || matches!(
                    record.failure_code,
                    Some(FailureCode::Cancelled | FailureCode::TimedOut)
                )
            {
                return Err("interrupted task has an invalid failure code".into());
            }
        }
    }

    if matches!(
        record.state,
        TaskState::Queued | TaskState::Running | TaskState::Cancelling
    ) && record.ledger_run_id.is_some()
    {
        return Err("non-terminal task must not carry a ledger run id".into());
    }
    if record.lease.is_some() && !matches!(record.state, TaskState::Running | TaskState::Cancelling)
    {
        return Err("lease is only valid for an active task".into());
    }
    Ok(())
}

fn validate_stored_event(event: &TaskEvent) -> std::result::Result<(), String> {
    validate_text("event owner", &event.owner, 256).map_err(|error| error.to_string())?;
    validate_text("event task id", &event.task_id, 256).map_err(|error| error.to_string())?;
    if let Some(actor) = &event.actor_instance {
        validate_text("event actor", actor, 256).map_err(|error| error.to_string())?;
    }
    if event.sequence == 0 {
        return Err("event sequence must be positive".into());
    }

    let actor_present = event.actor_instance.is_some();
    let valid = match event.kind {
        TaskEventKind::Created => {
            event.revision == 0
                && event.executor_epoch == 0
                && event.from_state.is_none()
                && event.to_state == TaskState::Queued
                && !actor_present
        }
        TaskEventKind::ControllerAttached => {
            event.revision > 0
                && event.executor_epoch > 0
                && event.from_state == Some(TaskState::Queued)
                && event.to_state == TaskState::Running
                && actor_present
        }
        TaskEventKind::CancelRequested => {
            event.revision > 0
                && !actor_present
                && matches!(
                    (event.from_state, event.to_state, event.executor_epoch),
                    (Some(TaskState::Queued), TaskState::Cancelled, 0)
                )
                || event.revision > 0
                    && !actor_present
                    && event.executor_epoch > 0
                    && event.from_state == Some(TaskState::Running)
                    && event.to_state == TaskState::Cancelling
        }
        TaskEventKind::Settled => {
            let from_queued = event.from_state == Some(TaskState::Queued)
                && event.executor_epoch == 0
                && matches!(event.to_state, TaskState::Failed | TaskState::Cancelled)
                && !actor_present;
            let from_active = matches!(
                event.from_state,
                Some(TaskState::Running | TaskState::Cancelling)
            ) && event.executor_epoch > 0
                && matches!(
                    event.to_state,
                    TaskState::Succeeded
                        | TaskState::Failed
                        | TaskState::TimedOut
                        | TaskState::Cancelled
                )
                && actor_present;
            event.revision > 0 && (from_queued || from_active)
        }
        TaskEventKind::Interrupted => {
            let from_queued = event.from_state == Some(TaskState::Queued)
                && event.executor_epoch == 0
                && !actor_present;
            let from_active = matches!(
                event.from_state,
                Some(TaskState::Running | TaskState::Cancelling)
            ) && event.executor_epoch > 0
                && actor_present;
            event.revision > 0
                && event.to_state == TaskState::Interrupted
                && (from_queued || from_active)
        }
        TaskEventKind::LeaseClaimed | TaskEventKind::LeaseRenewed => {
            event.revision > 0
                && event.executor_epoch > 0
                && actor_present
                && matches!(
                    (event.from_state, event.to_state),
                    (Some(TaskState::Running), TaskState::Running)
                        | (Some(TaskState::Cancelling), TaskState::Cancelling)
                )
        }
    };
    if !valid {
        return Err(format!(
            "event {:?} has an invalid lifecycle transition",
            event.kind
        ));
    }
    Ok(())
}

fn parse_column<T>(value: &str, index: usize) -> rusqlite::Result<T>
where
    T: FromStr<Err = TaskStoreError>,
{
    value.parse().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn timestamp_column(row: &Row<'_>, index: usize, field: &str) -> rusqlite::Result<DateTime<Utc>> {
    timestamp_from_millis(index, stored_column(row, index, field, Type::Integer)?)
}

fn optional_timestamp_column(
    row: &Row<'_>,
    index: usize,
    field: &str,
) -> rusqlite::Result<Option<DateTime<Utc>>> {
    stored_column::<Option<i64>>(row, index, field, Type::Integer)?
        .map(|value| timestamp_from_millis(index, value))
        .transpose()
}

fn timestamp_from_millis(index: usize, value: i64) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_millis(value).ok_or_else(|| {
        data_error(
            index,
            Type::Integer,
            format!("timestamp milliseconds {value} are out of range"),
        )
    })
}

fn u64_column(row: &Row<'_>, index: usize, field: &str) -> rusqlite::Result<u64> {
    let value: i64 = stored_column(row, index, field, Type::Integer)?;
    u64::try_from(value).map_err(|_| {
        data_error(
            index,
            Type::Integer,
            format!("{field} must not be negative"),
        )
    })
}

fn i32_column(row: &Row<'_>, index: usize, field: &str) -> rusqlite::Result<i32> {
    let value: i64 = required_column(row, index, field, Type::Integer)?;
    i32::try_from(value)
        .map_err(|_| data_error(index, Type::Integer, format!("{field} exceeds an i32")))
}

fn required_column<T>(
    row: &Row<'_>,
    index: usize,
    field: &str,
    value_type: Type,
) -> rusqlite::Result<T>
where
    T: rusqlite::types::FromSql,
{
    let value: Option<T> = stored_column(row, index, field, value_type)?;
    value.ok_or_else(|| {
        data_error(
            index,
            Type::Null,
            format!("required column {field} is null"),
        )
    })
}

fn stored_column<T>(
    row: &Row<'_>,
    index: usize,
    field: &str,
    value_type: Type,
) -> rusqlite::Result<T>
where
    T: rusqlite::types::FromSql,
{
    row.get(index).map_err(|error| {
        data_error(
            index,
            value_type,
            format!("stored column `{field}` cannot be decoded: {error}"),
        )
    })
}

fn data_error(index: usize, value_type: Type, message: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        value_type,
        Box::new(TaskStoreError::CorruptData(message)),
    )
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    #[cfg(unix)]
    use std::sync::Barrier;
    use std::sync::RwLock;
    use std::time::Duration;

    #[cfg(unix)]
    use rusqlite::ErrorCode;
    use rusqlite::OpenFlags;
    #[cfg(unix)]
    use vyane_store::DATABASE_CREATE_PREFIX;
    #[cfg(windows)]
    use vyane_store::path::is_windows_verbatim;
    #[cfg(unix)]
    use vyane_store::sqlite_sidecar;
    use vyane_store::{DatabaseHeader, SQLITE_HEADER_LEN, SQLITE_HEADER_MAGIC};

    use crate::{SqliteDispatchStore, TaskKind, TaskOrigin};
    use vyane_core::ErrorKind;

    use super::*;

    fn parse_database_header(header: &[u8]) -> Result<DatabaseHeader> {
        Ok(vyane_store::parse_database_header(header)?)
    }

    fn read_database_header(path: &Path) -> Result<DatabaseHeader> {
        Ok(vyane_store::read_database_header(path)?)
    }

    fn connection_lock_key(path: &Path) -> Result<PathBuf> {
        Ok(vyane_store::canonical_db_key(path)?)
    }

    fn process_connection_lock(path: &Path) -> Result<Arc<RwLock<()>>> {
        Ok(vyane_store::process_lifecycle_lock(path)?)
    }

    fn enable_wal(connection: &Connection) -> Result<()> {
        Ok(vyane_store::enable_wal(connection)?)
    }

    #[cfg(unix)]
    fn create_closed_database_candidate(parent: &Path) -> Result<PathBuf> {
        Ok(vyane_store::path::create_closed_database_candidate(parent)?)
    }

    #[cfg(unix)]
    fn publish_database_candidate(candidate: &Path, path: &Path) -> Result<()> {
        Ok(vyane_store::path::publish_database_candidate(
            candidate, path,
        )?)
    }

    #[cfg(unix)]
    fn prepare_database_path(path: &Path) -> Result<()> {
        Ok(vyane_store::prepare_database_path(path)?)
    }

    #[cfg(unix)]
    fn open_database(path: &Path) -> Result<Connection> {
        Ok(vyane_store::open_database(path)?)
    }

    #[cfg(unix)]
    fn validate_database_files(path: &Path) -> Result<()> {
        Ok(vyane_store::validate_database_files(path)?)
    }

    fn sqlite_header(user_version: i32, application_id: i32) -> Vec<u8> {
        let mut header = vec![0_u8; SQLITE_HEADER_LEN];
        header[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        header[60..64].copy_from_slice(&user_version.to_be_bytes());
        header[68..72].copy_from_slice(&application_id.to_be_bytes());
        header
    }

    #[test]
    fn parse_database_header_reads_big_endian_fields_and_fails_closed() {
        assert_eq!(
            parse_database_header(&sqlite_header(3, 0x5659_444C)).expect("header test step"),
            DatabaseHeader {
                user_version: 3,
                application_id: 0x5659_444C,
            }
        );
        assert_eq!(
            parse_database_header(&sqlite_header(0, -1))
                .expect("header test step")
                .application_id,
            -1
        );

        let error = parse_database_header(&sqlite_header(0, 0)[..SQLITE_HEADER_LEN - 1])
            .expect_err("header check must fail");
        assert_eq!(error.as_str(), "corrupt_data");
        assert!(error.to_string().contains("too short"));
        assert!(parse_database_header(&[]).is_err());

        let mut wrong_magic = sqlite_header(0, 0);
        wrong_magic[15] = b'x';
        let error = parse_database_header(&wrong_magic).expect_err("header check must fail");
        assert_eq!(error.as_str(), "corrupt_data");
        assert!(error.to_string().contains("not a SQLite database"));

        let error =
            parse_database_header(&sqlite_header(-1, 0)).expect_err("header check must fail");
        assert_eq!(error.as_str(), "corrupt_data");
        assert!(error.to_string().contains("user_version"));
    }

    #[test]
    fn read_database_header_reads_only_the_prefix_and_rejects_non_files() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("header.sqlite3");
        let mut contents = sqlite_header(1, 7);
        contents.extend_from_slice(&[0xa5; 4096]);
        std::fs::write(&path, &contents).expect("header test step");
        assert_eq!(
            read_database_header(&path).expect("header test step"),
            DatabaseHeader {
                user_version: 1,
                application_id: 7,
            }
        );
        assert_eq!(std::fs::read(&path).expect("header test step"), contents);

        let error = read_database_header(directory.path()).expect_err("header check must fail");
        assert_eq!(error.as_str(), "invalid_input");
    }

    #[cfg(unix)]
    #[test]
    fn read_database_header_rejects_a_symlinked_file() {
        let directory = crate::test_support::private_tempdir();
        let target = directory.path().join("target.sqlite3");
        std::fs::write(&target, sqlite_header(1, 7)).expect("header test step");
        let link = directory.path().join("link.sqlite3");
        std::os::unix::fs::symlink(&target, &link).expect("header test step");

        let error = read_database_header(&link).expect_err("header check must fail");
        assert_eq!(error.as_str(), "invalid_input");
        assert!(error.to_string().contains("symlink"));
    }

    #[cfg(unix)]
    const LOCK_PROBE_DATABASE: &str = "VYANE_TASK_LOCK_PROBE_DATABASE";
    const READ_GAP_SETTLE_DATABASE: &str = "VYANE_TASK_READ_GAP_DATABASE";
    const READ_GAP_SETTLE_TASK_ID: &str = "VYANE_TASK_READ_GAP_TASK_ID";
    const READ_GAP_SETTLE_REVISION: &str = "VYANE_TASK_READ_GAP_REVISION";
    const READ_GAP_SETTLE_EPOCH: &str = "VYANE_TASK_READ_GAP_EPOCH";
    const READ_GAP_SETTLE_AT_MS: &str = "VYANE_TASK_READ_GAP_AT_MS";

    #[cfg(unix)]
    #[test]
    fn first_creation_closes_candidates_before_atomic_publication() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("first-create.sqlite3");
        let candidates = (0..8)
            .map(|_| {
                create_closed_database_candidate(directory.path())
                    .expect("create closed database candidate")
            })
            .collect::<Vec<_>>();
        assert!(
            !path.exists(),
            "the final path must stay hidden while candidates are prepared"
        );
        for candidate in &candidates {
            let metadata =
                std::fs::symlink_metadata(candidate).expect("inspect database candidate");
            assert!(metadata.is_file());
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        }

        let barrier = Arc::new(Barrier::new(candidates.len()));
        let path = Arc::new(path);
        let publishers = candidates
            .into_iter()
            .map(|candidate| {
                let barrier = Arc::clone(&barrier);
                let path = Arc::clone(&path);
                std::thread::spawn(move || {
                    barrier.wait();
                    publish_database_candidate(&candidate, &path)
                        .expect("publish database candidate");
                })
            })
            .collect::<Vec<_>>();
        for publisher in publishers {
            publisher.join().expect("join database publisher");
        }

        validate_database_files(&path).expect("validate published database");
        assert_eq!(
            std::fs::symlink_metadata(&*path)
                .expect("inspect published database")
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        assert!(
            std::fs::read_dir(directory.path())
                .expect("list database directory")
                .all(|entry| {
                    !entry
                        .expect("read database directory entry")
                        .file_name()
                        .to_string_lossy()
                        .starts_with(DATABASE_CREATE_PREFIX)
                })
        );

        let rejected = create_closed_database_candidate(directory.path())
            .expect("create candidate for rejected publication");
        let unsafe_winner = directory.path().join("unsafe-winner.sqlite3");
        std::fs::write(&unsafe_winner, b"unsafe winner").expect("create unsafe winner");
        std::fs::set_permissions(&unsafe_winner, std::fs::Permissions::from_mode(0o644))
            .expect("make winner mode unsafe");
        assert!(matches!(
            publish_database_candidate(&rejected, &unsafe_winner),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert!(!rejected.exists());
    }

    #[test]
    fn write_transaction_rechecks_schema_after_acquiring_the_writer_lock() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("schema-race.sqlite3");
        let store = SqliteTaskStore::open(&path).expect("initialize task store");

        // This connection has already passed the ordinary connection-level
        // schema check, exactly like a writer paused immediately before BEGIN.
        let mut stale_connection = store.connection().expect("open prechecked connection");
        let upgraded = Connection::open(&path).expect("open migration connection");
        upgraded
            .pragma_update(None, "user_version", 4)
            .expect("advance database schema version");
        drop(upgraded);

        let error = match write_transaction(&mut stale_connection) {
            Ok(_) => panic!("stale writer must not enter a newer schema"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            TaskStoreError::UnsupportedSchema {
                found: 4,
                supported: 3
            }
        ));
    }

    #[test]
    fn resident_engine_rejects_out_of_process_schema_upgrade_on_reads_and_writes() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("resident-schema-upgrade.sqlite3");
        let store = SqliteTaskStore::open(&path).expect("initialize task store");
        let seeded = running_task(&store, "before-upgrade");
        assert_eq!(
            store.get("local", "before-upgrade").expect("warm read"),
            Some(seeded)
        );

        let upgraded = Connection::open(&path).expect("open external migration connection");
        upgraded
            .pragma_update(None, "user_version", 4)
            .expect("advance database schema version");
        drop(upgraded);

        let read_err = store
            .get("local", "before-upgrade")
            .expect_err("resident reader must reject upgraded schema");
        assert!(matches!(
            read_err,
            TaskStoreError::UnsupportedSchema {
                found: 4,
                supported: 3
            }
        ));

        let write_err = store
            .create(
                "local",
                NewTask {
                    id: "after-upgrade".into(),
                    kind: TaskKind::Dispatch,
                    origin: TaskOrigin::RestAsync,
                    task_digest: "0123456789abcdef".into(),
                    target_key: "test/model".into(),
                    created_at: DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000)
                        .expect("timestamp"),
                },
            )
            .expect_err("resident writer must reject upgraded schema");
        assert!(matches!(
            write_err,
            TaskStoreError::UnsupportedSchema {
                found: 4,
                supported: 3
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn preparing_an_existing_database_does_not_release_its_posix_writer_lock() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("lock-probe.sqlite3");
        prepare_database_path(&path).expect("prepare database path");

        let mut connection = open_database(&path).expect("open lock holder");
        connection
            .pragma_update(None, "journal_mode", "DELETE")
            .expect("select rollback journal mode");
        connection
            .execute_batch("CREATE TABLE lock_probe (value INTEGER NOT NULL);")
            .expect("create lock probe table");
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .expect("acquire writer lock");
        transaction
            .execute("INSERT INTO lock_probe (value) VALUES (1)", [])
            .expect("write inside held transaction");

        prepare_database_path(&path).expect("validate existing database without reopening it");

        let status = Command::new(std::env::current_exe().expect("resolve test executable"))
            .arg("sqlite::tests::posix_writer_lock_probe")
            .arg("--exact")
            .arg("--ignored")
            .arg("--nocapture")
            .env(LOCK_PROBE_DATABASE, &path)
            .status()
            .expect("run external lock probe");
        assert!(status.success(), "external writer acquired the lock");

        transaction.commit().expect("commit held transaction");
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_existing_database_modes_fail_closed_without_repair() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("unsafe-mode.sqlite3");
        prepare_database_path(&path).expect("create database file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .expect("make database mode unsafe");

        let error = SqliteTaskStore::open(&path).expect_err("unsafe mode must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .expect("read database metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o640,
            "online validation must not repair an existing database"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("restore safe main database mode");
        let wal = sqlite_sidecar(&path, "-wal");
        std::fs::write(&wal, b"unsafe sidecar fixture").expect("create sidecar fixture");
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o644))
            .expect("make sidecar mode unsafe");
        let error = SqliteTaskStore::open(&path).expect_err("unsafe sidecar must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));
        assert_eq!(
            std::fs::symlink_metadata(&wal)
                .expect("read sidecar metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o644,
            "online validation must not repair an existing sidecar"
        );
    }

    #[cfg(unix)]
    #[test]
    fn database_paths_and_sidecars_reject_symlinks() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = crate::test_support::private_tempdir();
        let real_parent = directory.path().join("real");
        std::fs::create_dir(&real_parent).expect("create real parent");
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700))
            .expect("secure real parent");
        let linked_parent = directory.path().join("linked");
        symlink(&real_parent, &linked_parent).expect("create parent symlink");
        let error = SqliteTaskStore::open(linked_parent.join("tasks.sqlite3"))
            .expect_err("symlinked parent must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));

        let main_target = directory.path().join("main-target.sqlite3");
        std::fs::write(&main_target, b"target").expect("create main symlink target");
        std::fs::set_permissions(&main_target, std::fs::Permissions::from_mode(0o600))
            .expect("secure main symlink target");
        let linked_main = directory.path().join("linked-main.sqlite3");
        symlink(&main_target, &linked_main).expect("create main database symlink");
        let error = SqliteTaskStore::open(&linked_main)
            .expect_err("main database symlink must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));

        let non_regular = directory.path().join("directory.sqlite3");
        std::fs::create_dir(&non_regular).expect("create non-regular database fixture");
        let error = SqliteTaskStore::open(&non_regular)
            .expect_err("non-regular database path must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));

        let path = directory.path().join("tasks.sqlite3");
        prepare_database_path(&path).expect("create main database");
        let symlink_target = directory.path().join("sidecar-target");
        std::fs::write(&symlink_target, b"target").expect("create symlink target");
        std::fs::set_permissions(&symlink_target, std::fs::Permissions::from_mode(0o600))
            .expect("secure symlink target");
        symlink(&symlink_target, sqlite_sidecar(&path, "-wal")).expect("create sidecar symlink");
        let error = SqliteTaskStore::open(&path).expect_err("sidecar symlink must be rejected");
        assert!(matches!(error, TaskStoreError::InvalidInput(_)));
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "subprocess-only POSIX writer lock probe"]
    fn posix_writer_lock_probe() {
        let Some(path) = std::env::var_os(LOCK_PROBE_DATABASE) else {
            return;
        };
        let connection = Connection::open(path).expect("open probe database");
        connection
            .busy_timeout(Duration::from_millis(100))
            .expect("configure probe timeout");
        let error = connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect_err("external writer unexpectedly acquired the lock");
        assert!(matches!(
            error.sqlite_error_code(),
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
        ));
    }

    #[test]
    #[ignore = "subprocess-only cross-process settlement helper for read-gap snapshot test"]
    fn read_gap_settle_probe() {
        let Some(path) = std::env::var_os(READ_GAP_SETTLE_DATABASE) else {
            return;
        };
        let id = std::env::var(READ_GAP_SETTLE_TASK_ID).expect("read-gap task id");
        let revision: u64 = std::env::var(READ_GAP_SETTLE_REVISION)
            .expect("read-gap revision")
            .parse()
            .expect("parse read-gap revision");
        let epoch: u64 = std::env::var(READ_GAP_SETTLE_EPOCH)
            .expect("read-gap epoch")
            .parse()
            .expect("parse read-gap epoch");
        let at_ms: i64 = std::env::var(READ_GAP_SETTLE_AT_MS)
            .expect("read-gap timestamp")
            .parse()
            .expect("parse read-gap timestamp");
        let store = SqliteTaskStore::open(path).expect("open read-gap task store");
        store
            .settle(
                "local",
                &id,
                revision,
                epoch,
                TaskSettlement::Succeeded {
                    ledger_run_id: Some("run-gap".into()),
                    persistence: Some(failed_ledger_persistence()),
                },
                DateTime::<Utc>::from_timestamp_millis(at_ms).expect("valid read-gap timestamp"),
            )
            .expect("settle task from external process during read gap");
    }

    #[test]
    fn settlement_between_task_and_persistence_reads_stays_one_snapshot() {
        let directory = crate::test_support::private_tempdir();
        let store =
            SqliteTaskStore::open(directory.path().join("tasks.sqlite3")).expect("open task store");
        let get_running = running_task(&store, "get-gap");
        let list_running = running_task(&store, "list-gap");
        let persistence = failed_ledger_persistence();

        let _guard = ReadGapHookGuard;
        set_task_persistence_read_gap_hook({
            let store = store.clone();
            move || {
                settle_succeeded_from_subprocess(&store, &get_running);
            }
        });
        let during_get = store
            .get("local", "get-gap")
            .expect("get must not treat a concurrent settlement as corrupt")
            .expect("get task");
        assert_presettlement_snapshot(&during_get);
        let after_get = store
            .get("local", "get-gap")
            .expect("reread get")
            .expect("get task after settlement");
        assert_settled_snapshot(&after_get, persistence);

        set_task_persistence_read_gap_hook({
            let store = store.clone();
            move || {
                settle_succeeded_from_subprocess(&store, &list_running);
            }
        });
        let during_list = store
            .list("local", &TaskQuery::default())
            .expect("list must not treat a concurrent settlement as corrupt");
        let listed = during_list
            .items
            .iter()
            .find(|record| record.id == "list-gap")
            .expect("listed task");
        assert_presettlement_snapshot(listed);
        let after_list = store
            .list("local", &TaskQuery::default())
            .expect("reread list");
        let listed = after_list
            .items
            .iter()
            .find(|record| record.id == "list-gap")
            .expect("listed task after settlement");
        assert_settled_snapshot(listed, persistence);
    }

    struct ReadGapHookGuard;

    impl Drop for ReadGapHookGuard {
        fn drop(&mut self) {
            clear_task_persistence_read_gap_hook();
        }
    }

    fn running_task(store: &SqliteTaskStore, id: &str) -> TaskRecord {
        let created = DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000).expect("timestamp");
        let queued = store
            .create(
                "local",
                NewTask {
                    id: id.to_string(),
                    kind: TaskKind::Dispatch,
                    origin: TaskOrigin::RestAsync,
                    task_digest: "0123456789abcdef".to_string(),
                    target_key: "test/model".to_string(),
                    created_at: created,
                },
            )
            .expect("create task");
        store
            .attach_controller(
                "local",
                id,
                queued.revision,
                queued.executor_epoch,
                ControllerRef::InProcess {
                    instance_id: "server-a".into(),
                },
                None,
                created + chrono::TimeDelta::seconds(1),
            )
            .expect("attach controller")
    }

    fn failed_ledger_persistence() -> TaskDispatchPersistence {
        TaskDispatchPersistence {
            ledger: TaskPersistenceStep::Failed {
                kind: ErrorKind::Io,
            },
            session: TaskPersistenceStep::NotRequested,
        }
    }

    fn settle_succeeded_from_subprocess(store: &SqliteTaskStore, running: &TaskRecord) {
        let settled_at = running.updated_at + chrono::TimeDelta::seconds(1);
        let status = Command::new(std::env::current_exe().expect("resolve test executable"))
            .arg("sqlite::tests::read_gap_settle_probe")
            .arg("--exact")
            .arg("--ignored")
            .arg("--nocapture")
            .env(READ_GAP_SETTLE_DATABASE, store.path())
            .env(READ_GAP_SETTLE_TASK_ID, &running.id)
            .env(READ_GAP_SETTLE_REVISION, running.revision.to_string())
            .env(READ_GAP_SETTLE_EPOCH, running.executor_epoch.to_string())
            .env(
                READ_GAP_SETTLE_AT_MS,
                settled_at.timestamp_millis().to_string(),
            )
            .status()
            .expect("spawn external settlement process during read gap");
        assert!(
            status.success(),
            "external read-gap settlement process failed with {status}"
        );
    }

    fn assert_presettlement_snapshot(record: &TaskRecord) {
        assert_eq!(record.state, TaskState::Running);
        assert!(record.persistence.is_none());
        assert!(record.finished_at.is_none());
        assert!(record.ledger_run_id.is_none());
        assert!(record.failure_code.is_none());
    }

    fn assert_settled_snapshot(record: &TaskRecord, persistence: TaskDispatchPersistence) {
        assert_eq!(record.state, TaskState::Succeeded);
        assert_eq!(record.persistence, Some(persistence));
        assert!(record.finished_at.is_some());
        assert_eq!(record.ledger_run_id.as_deref(), Some("run-gap"));
        assert!(record.failure_code.is_none());
    }

    #[test]
    fn attach_interrupted_ledger_run_id_links_once_idempotently_and_rejects_other_states() {
        let directory = crate::test_support::private_tempdir();
        let path = directory.path().join("tasks.sqlite3");
        let store = SqliteTaskStore::open(&path).expect("open task store");
        let running = running_task(&store, "lost-link");

        // Active (running) tasks refuse ledger_run_id attachment.
        let err = store
            .attach_interrupted_ledger_run_id(
                "local",
                &running.id,
                running.revision,
                running.executor_epoch,
                "run-lost-1",
            )
            .expect_err("running task must reject interrupted ledger link");
        assert!(matches!(
            err,
            TaskStoreError::InvalidState {
                state: TaskState::Running,
                ..
            }
        ));

        let interrupted = store
            .interrupt(
                "local",
                &running.id,
                running.revision,
                running.executor_epoch,
                FailureCode::WorkerLost,
                Utc::now(),
            )
            .expect("interrupt running task");
        assert!(interrupted.ledger_run_id.is_none());

        let linked = store
            .attach_interrupted_ledger_run_id(
                "local",
                &interrupted.id,
                interrupted.revision,
                interrupted.executor_epoch,
                "run-lost-1",
            )
            .expect("attach ledger run id to interrupted task");
        assert_eq!(linked.ledger_run_id.as_deref(), Some("run-lost-1"));
        assert_eq!(linked.revision, interrupted.revision);
        assert_eq!(linked.finished_at, interrupted.finished_at);
        assert_eq!(linked.updated_at, interrupted.updated_at);

        // Repeat with the exact same ledger_run_id is idempotent.
        let again = store
            .attach_interrupted_ledger_run_id(
                "local",
                &linked.id,
                linked.revision,
                linked.executor_epoch,
                "run-lost-1",
            )
            .expect("idempotent attach must succeed");
        assert_eq!(again, linked);

        // Overwriting with a different ledger_run_id is refused.
        let overwrite = store
            .attach_interrupted_ledger_run_id(
                "local",
                &linked.id,
                linked.revision,
                linked.executor_epoch,
                "run-lost-other",
            )
            .expect_err("overwriting ledger run id must fail");
        assert!(matches!(overwrite, TaskStoreError::InvalidState { .. }));

        // Persisted row passes full validation on reopen.
        drop(store);
        let reopened = SqliteTaskStore::open(&path).expect("reopen task store");
        let fetched = reopened
            .get("local", "lost-link")
            .expect("query task after reopen")
            .expect("persisted task row");
        assert_eq!(fetched, linked);
    }

    #[test]
    fn same_process_task_connections_serialize_across_aliased_handles_without_blocking_distinct_files()
     {
        use std::sync::mpsc::RecvTimeoutError;

        let directory = crate::test_support::private_tempdir();
        let direct = directory.path().join("tasks.sqlite3");
        let dotted = directory.path().join(".").join("tasks.sqlite3");
        let via_parent = directory
            .path()
            .join("nested")
            .join("..")
            .join("tasks.sqlite3");
        let other = directory.path().join("other.sqlite3");

        let store_direct = SqliteTaskStore::open(&direct).expect("open direct task store");
        let store_via_parent = SqliteTaskStore::open(&via_parent).expect("open aliased task store");
        let store_other = SqliteTaskStore::open(&other).expect("open distinct task store");
        let seeded = running_task(&store_direct, "job-1");

        let held = store_direct
            .connection()
            .expect("hold live task connection");

        let other_running = running_task(&store_other, "job-other");
        assert_eq!(other_running.id, "job-other");

        let (read_started_tx, read_started_rx) = std::sync::mpsc::channel();
        let (read_done_tx, read_done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            read_started_tx.send(()).expect("signal reader start");
            let loaded = store_via_parent.get("local", "job-1");
            read_done_tx.send(loaded).expect("send reader result");
        });
        read_started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reader started");
        assert!(
            matches!(
                read_done_rx.recv_timeout(Duration::from_millis(80)),
                Err(RecvTimeoutError::Timeout)
            ),
            "aliased same-process task read opened an overlapping SQLite connection while another handle was live"
        );

        let (open_started_tx, open_started_rx) = std::sync::mpsc::channel();
        let (open_done_tx, open_done_rx) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            open_started_tx.send(()).expect("signal opener start");
            let reopened = SqliteTaskStore::open(&dotted);
            open_done_tx
                .send(reopened.map(|_| ()))
                .expect("send opener result");
        });
        open_started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("opener started");
        assert!(
            matches!(
                open_done_rx.recv_timeout(Duration::from_millis(80)),
                Err(RecvTimeoutError::Timeout)
            ),
            "aliased same-process task open ran while another handle to the same database was live"
        );

        drop(held);

        let loaded = read_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("aliased task read must unblock once the held connection closes")
            .expect("aliased task read succeeded");
        assert_eq!(loaded, Some(seeded));
        open_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("aliased task open must unblock once the held connection closes")
            .expect("aliased task open succeeded");
        reader.join().expect("join reader");
        opener.join().expect("join opener");
    }

    #[test]
    fn aliased_paths_share_the_process_connection_lock_and_reclaim_on_drop() {
        let directory = crate::test_support::private_tempdir();
        let direct = directory.path().join("x.sqlite3");
        let dotted = directory.path().join(".").join("x.sqlite3");
        let via_parent = directory.path().join("nested").join("..").join("x.sqlite3");
        let dispatch = directory.path().join("dispatch.sqlite3");
        let dispatch_dotted = directory.path().join(".").join("dispatch.sqlite3");
        let other = directory.path().join("y.sqlite3");

        let a = SqliteTaskStore::open(&direct).expect("open direct task store");
        let b = SqliteTaskStore::open(&dotted).expect("open dotted task store");
        let c = SqliteTaskStore::open(&via_parent).expect("open parent-aliased task store");
        let d = SqliteTaskStore::open(&other).expect("open distinct task store");
        assert!(Arc::ptr_eq(&a.engine, &b.engine));
        assert!(Arc::ptr_eq(&a.engine, &c.engine));
        assert!(!Arc::ptr_eq(&a.engine, &d.engine));
        assert!(Arc::ptr_eq(
            a.engine.lifecycle_lock(),
            b.engine.lifecycle_lock()
        ));
        assert!(Arc::ptr_eq(
            a.engine.lifecycle_lock(),
            c.engine.lifecycle_lock()
        ));
        assert!(!Arc::ptr_eq(
            a.engine.lifecycle_lock(),
            d.engine.lifecycle_lock()
        ));

        let dispatch_a = SqliteDispatchStore::open(&dispatch).expect("open direct dispatch store");
        let dispatch_b =
            SqliteDispatchStore::open(&dispatch_dotted).expect("open dotted dispatch store");
        assert!(Arc::ptr_eq(
            &process_connection_lock(&dispatch).expect("lookup dispatch lock"),
            &process_connection_lock(&dispatch_dotted).expect("lookup dotted dispatch lock")
        ));
        drop((dispatch_a, dispatch_b));

        let stale_engine = Arc::downgrade(&a.engine);
        let stale = Arc::downgrade(a.engine.lifecycle_lock());
        drop((a, b, c));
        assert!(
            stale_engine.upgrade().is_none(),
            "registry must not keep a dropped store's resident engine alive"
        );
        assert!(
            stale.upgrade().is_none(),
            "registry must not keep a dropped store's mutex alive"
        );
        let _probe = process_connection_lock(&other).expect("sweep dead registry entries");
        assert!(stale.upgrade().is_none());
        let again = process_connection_lock(&direct).expect("reallocate lock after drop");
        assert!(!stale.ptr_eq(&Arc::downgrade(&again)));
    }

    #[test]
    fn case_aliases_share_the_process_connection_lock_before_the_file_exists() {
        let directory = crate::test_support::private_tempdir();
        let mixed = directory.path().join("Task.sqlite3");
        let lower = directory.path().join("task.sqlite3");
        let upper = directory.path().join("TASK.SQLITE3");

        let mixed_lock = process_connection_lock(&mixed).expect("lookup mixed-case lock");
        let lower_lock = process_connection_lock(&lower).expect("lookup lower-case lock");
        assert!(
            !mixed.exists() && !lower.exists(),
            "lock lookup must not create the database file"
        );

        if cfg!(any(windows, target_os = "macos")) {
            assert!(Arc::ptr_eq(&mixed_lock, &lower_lock));
            // Creating the file through one spelling must keep the other
            // spellings on the same mutex as the handles taken before it.
            let store = SqliteTaskStore::open(&upper).expect("open upper-case task store");
            assert!(Arc::ptr_eq(store.engine.lifecycle_lock(), &mixed_lock));
            assert!(Arc::ptr_eq(
                &process_connection_lock(&lower).expect("lookup lower-case lock after create"),
                &mixed_lock
            ));
        } else {
            assert!(!Arc::ptr_eq(&mixed_lock, &lower_lock));
        }
    }

    #[test]
    fn parent_case_aliases_share_the_process_connection_lock() {
        let directory = crate::test_support::private_tempdir();
        std::fs::create_dir(directory.path().join("Nested")).expect("create nested directory");
        let original = directory.path().join("Nested").join("x.sqlite3");
        let folded = directory.path().join("nested").join("x.sqlite3");
        if !cfg!(any(windows, target_os = "macos")) {
            // A case-sensitive parent spelling names a different directory;
            // creating it is out of scope for this case-folding check.
            return;
        }
        assert!(Arc::ptr_eq(
            &process_connection_lock(&original).expect("lookup original-case lock"),
            &process_connection_lock(&folded).expect("lookup folded parent lock")
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_trailing_dot_alias_shares_the_process_connection_lock() {
        let directory = crate::test_support::private_tempdir();
        let plain = directory.path().join("x.sqlite3");
        let dotted = directory.path().join("x.sqlite3.");
        assert!(Arc::ptr_eq(
            &process_connection_lock(&plain).expect("lookup plain lock"),
            &process_connection_lock(&dotted).expect("lookup trailing-dot lock")
        ));
    }

    #[test]
    fn enable_wal_verifies_journal_mode_readback_and_fails_closed_when_unsupported() {
        let memory = Connection::open_in_memory().expect("open in-memory sqlite connection");
        let memory_err = enable_wal(&memory)
            .expect_err("in-memory connection cannot enter WAL mode and must fail closed");
        assert!(
            matches!(
                &memory_err,
                TaskStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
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
                TaskStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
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
                TaskStoreError::Io(io) if io.kind() == std::io::ErrorKind::Unsupported
            ) || matches!(&readonly_err, TaskStoreError::Sqlite(_)),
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
    fn connection_lock_key_does_not_create_missing_parents_and_stays_stable() {
        let directory = crate::test_support::private_tempdir();
        let uncreated_nested = directory
            .path()
            .join("uncreated-a")
            .join("uncreated-b")
            .join("tasks.sqlite3");
        let pre_create_key =
            connection_lock_key(&uncreated_nested).expect("lock key for uncreated nested path");
        assert!(
            !directory.path().join("uncreated-a").exists(),
            "connection_lock_key must not create directories on disk"
        );
        let _lock = process_connection_lock(&uncreated_nested).expect("lookup uncreated lock");
        assert!(
            !directory.path().join("uncreated-a").exists(),
            "process_connection_lock must not create directories on disk"
        );

        let store = SqliteTaskStore::open(&uncreated_nested).expect("open nested task store");
        assert!(
            directory
                .path()
                .join("uncreated-a")
                .join("uncreated-b")
                .is_dir(),
            "write-path open still creates the parent after the lock is held"
        );
        let post_create_key = connection_lock_key(&uncreated_nested)
            .expect("lock key after nested database creation");
        assert_eq!(
            pre_create_key, post_create_key,
            "lock key must remain stable before and after parent/file creation"
        );
        drop(store);

        let direct = directory.path().join("tasks.sqlite3");
        let dotted = directory.path().join(".").join("tasks.sqlite3");
        let via_uncreated_parent = directory
            .path()
            .join("phantom")
            .join("..")
            .join("tasks.sqlite3");
        assert_eq!(
            connection_lock_key(&direct).expect("direct key"),
            connection_lock_key(&dotted).expect("dotted key")
        );
        assert_eq!(
            connection_lock_key(&direct).expect("direct key"),
            connection_lock_key(&via_uncreated_parent).expect("parent-traversal key")
        );
        assert!(
            !directory.path().join("phantom").exists(),
            "parent traversal lookup must not create intermediate directories"
        );

        #[cfg(any(windows, target_os = "macos"))]
        {
            let upper = directory.path().join("TASKS.SQLITE3");
            let mixed = directory.path().join("Tasks.Sqlite3");
            let uncreated_lower = directory.path().join("case-dir").join("tasks.sqlite3");
            let uncreated_mixed = directory.path().join("Case-Dir").join("Tasks.Sqlite3");
            assert_eq!(
                connection_lock_key(&uncreated_lower).expect("uncreated lowercase nested key"),
                connection_lock_key(&uncreated_mixed).expect("uncreated mixed-case nested key")
            );
            assert!(
                !directory.path().join("case-dir").exists(),
                "case-folded lookup must not create the missing parent"
            );
            assert_eq!(
                connection_lock_key(&direct).expect("lowercase key"),
                connection_lock_key(&upper).expect("uppercase key before file creation")
            );
            assert_eq!(
                connection_lock_key(&direct).expect("lowercase key"),
                connection_lock_key(&mixed).expect("mixed-case key before file creation")
            );
        }

        #[cfg(windows)]
        {
            let direct_key = connection_lock_key(&direct).expect("direct windows key");
            let trailing_dot = directory.path().join("tasks.sqlite3.");
            let trailing_dots = directory.path().join("tasks.sqlite3...");
            let nested_trailing_dot = directory
                .path()
                .join("uncreated-dot.")
                .join("tasks.sqlite3.");
            let nested_clean = directory.path().join("uncreated-dot").join("tasks.sqlite3");
            assert_eq!(
                direct_key,
                connection_lock_key(&trailing_dot).expect("trailing-dot alias key")
            );
            assert_eq!(
                direct_key,
                connection_lock_key(&trailing_dots).expect("multi-trailing-dot alias key")
            );
            assert_eq!(
                connection_lock_key(&nested_clean).expect("nested clean key"),
                connection_lock_key(&nested_trailing_dot).expect("nested trailing-dot key")
            );
            assert!(!directory.path().join("uncreated-dot").exists());

            let canonical_dir = std::fs::canonicalize(directory.path()).expect("canonical dir");
            let verbatim_direct = canonical_dir.join("tasks.sqlite3");
            assert!(is_windows_verbatim(&verbatim_direct));
            assert_eq!(
                direct_key,
                connection_lock_key(&verbatim_direct).expect("verbatim prefix alias key")
            );

            assert!(matches!(
                connection_lock_key(&directory.path().join("...")),
                Err(TaskStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                connection_lock_key(&directory.path().join("   ")),
                Err(TaskStoreError::InvalidInput(_))
            ));
        }

        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let upper = directory.path().join("TASKS.SQLITE3");
            assert_ne!(
                connection_lock_key(&direct).expect("lowercase linux key"),
                connection_lock_key(&upper).expect("uppercase linux key"),
                "Linux must preserve exact case semantics in lock keys"
            );
        }

        assert!(matches!(
            connection_lock_key(Path::new("")),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            connection_lock_key(&directory.path().join("..")),
            Err(TaskStoreError::InvalidInput(_))
        ));
        let trailing_sep =
            PathBuf::from(format!("{}{}", direct.display(), std::path::MAIN_SEPARATOR));
        assert!(matches!(
            connection_lock_key(&trailing_sep),
            Err(TaskStoreError::InvalidInput(_))
        ));
    }

    // `ΤΑΣ-1.db` (U+03A3) and `τασ-1.db` (U+03C3) are one file on a
    // case-insensitive volume. One-way lowercase maps the capital sigma to
    // final sigma before `-`, so both spellings must share a lock key before
    // either file exists.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn connection_lock_key_folds_unicode_case_aliases_before_file_creation() {
        let directory = crate::test_support::private_tempdir();
        let capital_sigma = directory.path().join("\u{03A4}\u{0391}\u{03A3}-1.db");
        let small_sigma = directory.path().join("\u{03C4}\u{03B1}\u{03C3}-1.db");
        assert!(
            !capital_sigma.exists(),
            "capital-sigma file must not exist before the lookup"
        );
        assert!(
            !small_sigma.exists(),
            "small-sigma file must not exist before the lookup"
        );
        assert_eq!(
            connection_lock_key(&capital_sigma).expect("capital-sigma lock key"),
            connection_lock_key(&small_sigma).expect("small-sigma lock key")
        );
        assert!(
            !capital_sigma.exists(),
            "lock key lookup must not create the capital-sigma file"
        );
        assert!(
            !small_sigma.exists(),
            "lock key lookup must not create the small-sigma file"
        );
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
mod windows_securefile_tests {
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;

    use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};
    use vyane_store::path::{
        WINDOWS_ERROR_ACCESS_DENIED, WINDOWS_ERROR_SHARING_VIOLATION, is_transient_windows_io,
        retry_windows_transient,
    };
    use vyane_store::sqlite_sidecar;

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
        let nested = root.path().join("nested").join("tasks");
        let path = nested.join("tasks.sqlite");

        let store = SqliteTaskStore::open(&path).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&nested), None, false).unwrap(),
            None
        );
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
        assert_eq!(store.get("local", "missing").unwrap(), None);
    }

    #[test]
    fn open_fails_closed_on_non_private_database_or_wal_sidecar() {
        let root = crate::test_support::private_tempdir();
        let db_path = root.path().join("tasks.sqlite");
        let store = SqliteTaskStore::open(&db_path).unwrap();

        grant_everyone_read(&db_path, false);
        assert_eq!(
            private_problem(SecureTarget::Path(&db_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert!(matches!(
            SqliteTaskStore::open(&db_path),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.get("local", "any"),
            Err(TaskStoreError::InvalidInput(_))
        ));
        drop(store);
        assert!(matches!(
            SqliteTaskStore::get_readonly(&db_path, "local", "any"),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert_eq!(
            private_problem(SecureTarget::Path(&db_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let wal_db = root.path().join("wal-check.sqlite");
        let wal_store = SqliteTaskStore::open(&wal_db).unwrap();
        let wal_path = sqlite_sidecar(&wal_db, "-wal");
        std::fs::write(&wal_path, b"wal-fixture").unwrap();
        grant_everyone_read(&wal_path, false);
        assert_eq!(
            private_problem(SecureTarget::Path(&wal_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert!(matches!(
            SqliteTaskStore::open(&wal_db),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            wal_store.get("local", "any"),
            Err(TaskStoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn open_fails_closed_on_directories_and_junctions() {
        let root = crate::test_support::private_tempdir();

        let dir_as_db = root.path().join("dir.sqlite");
        std::fs::create_dir(&dir_as_db).unwrap();
        assert!(matches!(
            SqliteTaskStore::open(&dir_as_db),
            Err(TaskStoreError::InvalidInput(_))
        ));

        let wal_dir_db = root.path().join("wal-dir.sqlite");
        std::fs::create_dir(sqlite_sidecar(&wal_dir_db, "-wal")).unwrap();
        assert!(matches!(
            SqliteTaskStore::open(&wal_dir_db),
            Err(TaskStoreError::InvalidInput(_))
        ));

        let real_target = root.path().join("real-target");
        std::fs::create_dir(&real_target).unwrap();
        let junction_parent = root.path().join("junction-parent");
        create_junction(&junction_parent, &real_target);
        let result = SqliteTaskStore::open(junction_parent.join("tasks.sqlite"));
        let _ = std::fs::remove_dir(&junction_parent);
        assert!(matches!(result, Err(TaskStoreError::InvalidInput(_))));
    }

    #[test]
    fn open_tightens_newly_created_sidecars_in_non_private_temp_parent() {
        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("tasks.sqlite");
        let store = SqliteTaskStore::open(&path).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
        let task = NewTask {
            id: "task-win-1".into(),
            kind: crate::TaskKind::Dispatch,
            origin: crate::TaskOrigin::CliDetached,
            task_digest: "a".repeat(64),
            target_key: "codex".into(),
            created_at: Utc::now(),
        };
        let created = store.create("local", task).unwrap();
        assert_eq!(created.id, "task-win-1");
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

    #[test]
    fn transient_windows_error_classification_and_retry_behavior() {
        let sharing = std::io::Error::from_raw_os_error(WINDOWS_ERROR_SHARING_VIOLATION);
        let access_denied = std::io::Error::from_raw_os_error(WINDOWS_ERROR_ACCESS_DENIED);
        let synthetic_eperm =
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "not the owner");
        let not_found = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");

        assert!(is_transient_windows_io(&sharing, false));
        assert!(is_transient_windows_io(&sharing, true));
        assert!(!is_transient_windows_io(&access_denied, false));
        assert!(is_transient_windows_io(&access_denied, true));
        assert!(!is_transient_windows_io(&synthetic_eperm, true));
        assert!(!is_transient_windows_io(&not_found, true));

        let mut attempts = 0usize;
        let recovered = retry_windows_transient(
            || {
                attempts += 1;
                if attempts < 3 {
                    Err(std::io::Error::from_raw_os_error(
                        WINDOWS_ERROR_ACCESS_DENIED,
                    ))
                } else {
                    Ok("ok")
                }
            },
            |error| is_transient_windows_io(error, true),
        )
        .unwrap();
        assert_eq!(recovered, "ok");
        assert_eq!(attempts, 3);

        let mut non_transient_attempts = 0usize;
        let err = retry_windows_transient(
            || -> std::result::Result<(), std::io::Error> {
                non_transient_attempts += 1;
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "not the owner",
                ))
            },
            |error| is_transient_windows_io(error, true),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(non_transient_attempts, 1);
    }

    #[test]
    fn concurrent_first_open_and_wal_churn_succeeds_without_permission_denied() {
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 8;
        const OPS_PER_THREAD: usize = 10;

        let root = crate::test_support::private_tempdir();
        let path = Arc::new(root.path().join("concurrent-win.sqlite"));
        let barrier = Arc::new(Barrier::new(THREADS));

        let handles = (0..THREADS)
            .map(|worker| {
                let path = Arc::clone(&path);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let store = SqliteTaskStore::open(&*path).unwrap();
                    let created_at =
                        DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000).unwrap();
                    for step in 0..OPS_PER_THREAD {
                        let id = format!("win-{worker}-{step}");
                        let task = NewTask {
                            id: id.clone(),
                            kind: crate::TaskKind::Dispatch,
                            origin: crate::TaskOrigin::RestAsync,
                            task_digest: "0123456789abcdef".into(),
                            target_key: "test/model".into(),
                            created_at,
                        };
                        let created = store.create("local", task).unwrap();
                        let loaded = store.get("local", &id).unwrap().unwrap();
                        assert_eq!(loaded, created);
                    }
                })
            })
            .collect::<Vec<_>>();

        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn concurrent_creates_in_non_private_parent_tolerate_sidecar_tightening_race() {
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 4;
        const ROUNDS: usize = 8;

        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("concurrent-non-private-parent.sqlite");
        let store = Arc::new(SqliteTaskStore::open(&path).unwrap());

        for round in 0..ROUNDS {
            let barrier = Arc::new(Barrier::new(THREADS));
            let created_at = DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000).unwrap();
            let handles = (0..THREADS)
                .map(|worker| {
                    let store = Arc::clone(&store);
                    let barrier = Arc::clone(&barrier);
                    let id = format!("workflow-race-{round}");
                    std::thread::spawn(move || {
                        let task = NewTask {
                            id: id.clone(),
                            kind: crate::TaskKind::Workflow,
                            origin: crate::TaskOrigin::Daemon,
                            task_digest: "b".repeat(64),
                            target_key: "workflow".into(),
                            created_at,
                        };
                        barrier.wait();
                        if worker > 0 {
                            std::thread::sleep(Duration::from_micros(
                                u64::try_from(worker).unwrap() * 200,
                            ));
                        }
                        match store.create("local", task) {
                            Ok(record) => (true, record),
                            Err(TaskStoreError::AlreadyExists { .. }) => {
                                let existing = store.get("local", &id).unwrap().unwrap();
                                (false, existing)
                            }
                            Err(error) => panic!("unexpected store error: {error}"),
                        }
                    })
                })
                .collect::<Vec<_>>();

            let results = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                results.iter().filter(|(created, _)| *created).count(),
                1,
                "round {round} should have exactly one creator"
            );
            assert_eq!(
                results.iter().filter(|(created, _)| !*created).count(),
                THREADS - 1,
                "round {round} should have THREADS - 1 idempotent readers"
            );
        }
    }

    #[test]
    fn offline_non_private_wal_sidecar_still_fails_closed_in_non_private_parent() {
        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("offline-tampered-wal.sqlite");
        let store = SqliteTaskStore::open(&path).unwrap();
        let wal_path = sqlite_sidecar(&path, "-wal");
        std::fs::write(&wal_path, b"offline-wal-fixture").unwrap();
        grant_everyone_read(&wal_path, false);
        assert_eq!(
            private_problem(SecureTarget::Path(&wal_path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        assert!(matches!(
            SqliteTaskStore::open(&path),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.get("local", "any"),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert_eq!(
            private_problem(SecureTarget::Path(&wal_path), None, false).unwrap(),
            Some(PrivateProblem::Mode),
            "read-only strict validation must not silently rewrite offline non-private sidecars"
        );

        // Also confirm a truly offline cold open fails closed without rewriting the sidecar.
        drop(store);
        assert!(matches!(
            SqliteTaskStore::open(&path),
            Err(TaskStoreError::InvalidInput(_))
        ));
        assert_eq!(
            private_problem(SecureTarget::Path(&wal_path), None, false).unwrap(),
            Some(PrivateProblem::Mode),
            "cold open must fail closed before SQLite touches an offline non-private sidecar"
        );
    }

    #[test]
    fn reopened_task_store_in_non_private_parent_tightens_sidecars_and_stays_usable() {
        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("reopen-tasks.sqlite");
        let created_at = DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000).unwrap();
        let make_task = |id: &str| NewTask {
            id: id.into(),
            kind: crate::TaskKind::Dispatch,
            origin: crate::TaskOrigin::CliDetached,
            task_digest: "c".repeat(64),
            target_key: "codex".into(),
            created_at,
        };

        {
            let initial = SqliteTaskStore::open(&path).unwrap();
            initial
                .create("local", make_task("task-before-close"))
                .unwrap();
        }
        assert!(
            !sqlite_sidecar(&path, "-wal").exists() && !sqlite_sidecar(&path, "-shm").exists(),
            "closing the last handle should let SQLite remove WAL sidecars before reopen"
        );

        let reopened = SqliteTaskStore::open(&path).unwrap();
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None,
                    "reopened {suffix} sidecar must be tightened immediately"
                );
            }
        }

        let loaded = reopened
            .get("local", "task-before-close")
            .unwrap()
            .expect("existing task must survive reopen");
        assert_eq!(loaded.id, "task-before-close");

        // Same-process second open attaches via strict validation.
        let second = SqliteTaskStore::open(&path).unwrap();
        assert_eq!(
            second
                .get("local", "task-before-close")
                .unwrap()
                .unwrap()
                .id,
            "task-before-close"
        );

        // Wait past the SecurityMonitor cache window so steady-state operations
        // re-run strict validation before the first write after reopen.
        std::thread::sleep(
            vyane_store::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(15),
        );

        assert_eq!(
            reopened
                .get("local", "task-before-close")
                .unwrap()
                .unwrap()
                .id,
            "task-before-close"
        );
        let written = reopened
            .create("local", make_task("task-after-reopen"))
            .unwrap();
        assert_eq!(written.id, "task-after-reopen");

        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None,
                    "post-write {suffix} sidecar must be private"
                );
            }
        }

        std::thread::sleep(
            vyane_store::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(15),
        );
        let third = SqliteTaskStore::open(&path).unwrap();
        assert_eq!(
            third.get("local", "task-after-reopen").unwrap().unwrap().id,
            "task-after-reopen"
        );
        assert_eq!(
            reopened
                .create("local", make_task("task-after-reopen-2"))
                .unwrap()
                .id,
            "task-after-reopen-2"
        );
    }

    #[test]
    fn reopened_dispatch_store_in_non_private_parent_tightens_sidecars_and_stays_usable() {
        use crate::{ScheduleSpec, SqliteDispatchStore};

        let root = tempfile::tempdir().unwrap();
        grant_everyone_read(root.path(), true);
        assert_eq!(
            private_problem(SecureTarget::Path(root.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = root.path().join("reopen-dispatch.sqlite");
        let now = DateTime::<Utc>::from_timestamp_millis(1_781_640_000_000).unwrap();

        {
            let initial = SqliteDispatchStore::open(&path).unwrap();
            initial
                .create_schedule(
                    "local",
                    ScheduleSpec::new("sched-before-close", 60, now),
                    now,
                )
                .unwrap();
        }
        assert!(
            !sqlite_sidecar(&path, "-wal").exists() && !sqlite_sidecar(&path, "-shm").exists(),
            "closing the last handle should let SQLite remove WAL sidecars before reopen"
        );

        let reopened = SqliteDispatchStore::open(&path).unwrap();
        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None,
                    "reopened {suffix} sidecar must be tightened immediately"
                );
            }
        }

        let loaded = reopened
            .get_schedule("local", "sched-before-close")
            .unwrap()
            .expect("existing schedule must survive reopen");
        assert_eq!(loaded.id, "sched-before-close");

        // Same-process second open attaches via strict validation.
        let second = SqliteDispatchStore::open(&path).unwrap();
        assert_eq!(
            second
                .get_schedule("local", "sched-before-close")
                .unwrap()
                .unwrap()
                .id,
            "sched-before-close"
        );

        // Wait past the SecurityMonitor cache window before the first write after reopen.
        std::thread::sleep(
            vyane_store::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(15),
        );

        assert_eq!(
            reopened
                .get_schedule("local", "sched-before-close")
                .unwrap()
                .unwrap()
                .id,
            "sched-before-close"
        );
        let created = reopened
            .create_schedule(
                "local",
                ScheduleSpec::new("sched-after-reopen", 120, now),
                now,
            )
            .unwrap();
        assert_eq!(created.id, "sched-after-reopen");

        for suffix in ["-wal", "-shm"] {
            let sidecar = sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None,
                    "post-write {suffix} sidecar must be private"
                );
            }
        }

        std::thread::sleep(
            vyane_store::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(15),
        );
        let third = SqliteDispatchStore::open(&path).unwrap();
        assert_eq!(
            third
                .get_schedule("local", "sched-after-reopen")
                .unwrap()
                .unwrap()
                .id,
            "sched-after-reopen"
        );
        assert_eq!(
            reopened
                .create_schedule(
                    "local",
                    ScheduleSpec::new("sched-after-reopen-2", 180, now),
                    now,
                )
                .unwrap()
                .id,
            "sched-after-reopen-2"
        );
    }
}
