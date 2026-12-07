//! `vyane task lease` and `vyane task schedule`.
//!
//! Both commands use the dispatch database (`dispatch.db` under the Vyane data
//! directory, or `--db`). That file is not the detached-run task database.
//! Schedule listing opens a serialized read-only SQLite connection after
//! [`SqliteDispatchStore::open`] and [`SqliteDispatchStore::get_schedule`] have
//! validated the database and owner, because the store currently exposes
//! single-id reads and due scans but not a full listing. The CLI subcommand is
//! one-shot (no concurrent in-process [`SqliteDispatchStore`] writer shares the
//! process), and the per-path mutex here serializes same-process list calls
//! against each other and their own store probe; full cross-handle
//! serialization requires exposing a listing method on [`SqliteDispatchStore`].

use std::collections::HashMap;
use std::io::Write as _;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde_json::{Value, json};
use vyane_task::{
    DISPATCH_SCHEMA_VERSION, ScheduleRecord, ScheduleSpec, SqliteDispatchStore, TaskStoreError,
    WorkLease,
};

use crate::app::StoragePaths;
use crate::cli::{
    DispatchStoreArgs, TaskLeaseClaimArgs, TaskLeaseCommand, TaskLeaseExpireArgs,
    TaskLeaseHandoffArgs, TaskLeaseHeartbeatArgs, TaskLeaseReleaseArgs, TaskScheduleAddArgs,
    TaskScheduleCommand, TaskScheduleDueArgs, TaskScheduleFinishArgs, TaskScheduleListArgs,
    TaskScheduleTriggerArgs,
};

const DISPATCH_DB_FILE: &str = "dispatch.db";
const MAX_TTL_SECS: i64 = 7 * 24 * 60 * 60;
const MAX_DUE_LIMIT: u64 = 1000;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Id used only to run the store's owner check. It is not a reserved schedule.
const OWNER_PROBE_ID: &str = "dispatch-list";

struct Rendered {
    human: String,
    json: Value,
}

enum Failure {
    Store(TaskStoreError),
    Usage(String),
}

impl Failure {
    fn code(&self) -> &str {
        match self {
            Self::Store(error) => error.as_str(),
            Self::Usage(_) => "invalid_input",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::Store(error) => error.to_string(),
            Self::Usage(message) => message.clone(),
        }
    }
}

impl From<TaskStoreError> for Failure {
    fn from(error: TaskStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for Failure {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(TaskStoreError::from(error))
    }
}

pub fn run_lease(command: TaskLeaseCommand) -> Result<ExitCode> {
    let json = lease_wants_json(&command);
    match dispatch_lease(command) {
        Ok(rendered) => write_success(json, &rendered),
        Err(error) => write_failure(json, &error),
    }
}

pub fn run_schedule(command: TaskScheduleCommand) -> Result<ExitCode> {
    let json = schedule_wants_json(&command);
    match dispatch_schedule(command) {
        Ok(rendered) => write_success(json, &rendered),
        Err(error) => write_failure(json, &error),
    }
}

fn dispatch_lease(command: TaskLeaseCommand) -> Result<Rendered, Failure> {
    match command {
        TaskLeaseCommand::Claim(args) => claim(args),
        TaskLeaseCommand::Heartbeat(args) => heartbeat(args),
        TaskLeaseCommand::Handoff(args) => handoff(args),
        TaskLeaseCommand::Release(args) => release(args),
        TaskLeaseCommand::Expire(args) => expire(args),
    }
}

fn dispatch_schedule(command: TaskScheduleCommand) -> Result<Rendered, Failure> {
    match command {
        TaskScheduleCommand::Add(args) => add_schedule(args),
        TaskScheduleCommand::List(args) => list_schedules_cmd(args),
        TaskScheduleCommand::Due(args) => due_schedules(args),
        TaskScheduleCommand::Trigger(args) => trigger_schedule(args),
        TaskScheduleCommand::Finish(args) => finish_schedule(args),
    }
}

fn claim(args: TaskLeaseClaimArgs) -> Result<Rendered, Failure> {
    let ttl = parse_ttl(args.ttl_secs)?;
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let lease = store.claim(&args.common.owner, &args.work_id, &args.holder, ttl, now)?;
    Ok(lease_rendered("claimed", &lease, &db))
}

fn heartbeat(args: TaskLeaseHeartbeatArgs) -> Result<Rendered, Failure> {
    let ttl = parse_ttl(args.ttl_secs)?;
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let lease = store.heartbeat(
        &args.common.owner,
        &args.work_id,
        &args.holder,
        args.epoch,
        ttl,
        now,
    )?;
    Ok(lease_rendered("heartbeat", &lease, &db))
}

fn handoff(args: TaskLeaseHandoffArgs) -> Result<Rendered, Failure> {
    let ttl = parse_ttl(args.ttl_secs)?;
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let lease = store.handoff(
        &args.common.owner,
        &args.work_id,
        &args.from,
        args.epoch,
        &args.to,
        &args.summary,
        ttl,
        now,
    )?;
    Ok(lease_rendered("handoff", &lease, &db))
}

fn release(args: TaskLeaseReleaseArgs) -> Result<Rendered, Failure> {
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let lease = store.release(
        &args.common.owner,
        &args.work_id,
        &args.holder,
        args.epoch,
        now,
    )?;
    Ok(lease_rendered("released", &lease, &db))
}

fn expire(args: TaskLeaseExpireArgs) -> Result<Rendered, Failure> {
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let work_ids = store.expire_stale_leases(&args.common.owner, now)?;
    let human = expire_line(&work_ids);
    let count = work_ids.len();
    Ok(Rendered {
        human,
        json: json!({
            "status": "success",
            "work_ids": work_ids,
            "count": count,
            "db": db,
        }),
    })
}

fn add_schedule(args: TaskScheduleAddArgs) -> Result<Rendered, Failure> {
    let interval_secs = parse_interval(args.interval_secs)?;
    let max_concurrency = parse_concurrency(args.max_concurrency)?;
    let now = resolve_now(args.common.now.as_deref())?;
    let first_due = match args.first_due.as_deref() {
        Some(raw) => parse_rfc3339(raw, "--first-due")?,
        None => now,
    };
    let (store, db) = open_store(args.common.db)?;
    let mut spec = ScheduleSpec::new(args.id, interval_secs, first_due);
    spec.enabled = !args.disabled;
    spec.max_concurrency = max_concurrency;
    let record = store.create_schedule(&args.common.owner, spec, now)?;
    Ok(schedule_rendered("added", &record, &db))
}

fn list_schedules_cmd(args: TaskScheduleListArgs) -> Result<Rendered, Failure> {
    // `--now` is accepted so every dispatch command shares one clock flag.
    let _now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let schedules = list_schedules(&store, &args.common.owner)?;
    Ok(schedule_list_rendered(
        "schedule",
        &schedules,
        &db,
        "no schedules",
    ))
}

fn due_schedules(args: TaskScheduleDueArgs) -> Result<Rendered, Failure> {
    let limit = parse_due_limit(args.limit)?;
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let schedules = store.due_schedules(&args.common.owner, now, limit)?;
    Ok(schedule_list_rendered(
        "due",
        &schedules,
        &db,
        "no schedules due",
    ))
}

fn trigger_schedule(args: TaskScheduleTriggerArgs) -> Result<Rendered, Failure> {
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let record = store.mark_triggered(&args.common.owner, &args.id, args.revision, now)?;
    Ok(schedule_rendered("triggered", &record, &db))
}

fn finish_schedule(args: TaskScheduleFinishArgs) -> Result<Rendered, Failure> {
    let now = resolve_now(args.common.now.as_deref())?;
    let (store, db) = open_store(args.common.db)?;
    let record = store.finish_run(&args.common.owner, &args.id, now)?;
    Ok(schedule_rendered("finished", &record, &db))
}

struct ReadOnlyListConnection<'lock> {
    // `connection` must precede `_guard` so Rust closes the SQLite handle
    // before releasing the per-path mutex, even on early error returns.
    connection: Connection,
    _guard: MutexGuard<'lock, ()>,
}

impl Deref for ReadOnlyListConnection<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

fn readonly_list_lock(path: &Path) -> Result<Arc<Mutex<()>>, Failure> {
    let key = canonical_lock_key(path)?;
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, weak| weak.upgrade().is_some());
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return Ok(lock);
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    Ok(lock)
}

fn canonical_lock_key(path: &Path) -> Result<PathBuf, Failure> {
    let Some(file_name) = path.file_name() else {
        return Err(Failure::Store(TaskStoreError::InvalidInput(
            "dispatch database path must include a file name".into(),
        )));
    };
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(windows)]
    let canonical_parent =
        std::fs::canonicalize(std::path::absolute(parent).map_err(TaskStoreError::Io)?)
            .map_err(TaskStoreError::Io)?;
    #[cfg(not(windows))]
    let canonical_parent = std::fs::canonicalize(parent).map_err(TaskStoreError::Io)?;
    Ok(canonical_parent.join(file_name))
}

fn reject_symlink_database(path: &Path) -> Result<(), Failure> {
    let metadata = std::fs::symlink_metadata(path).map_err(TaskStoreError::Io)?;
    if metadata.file_type().is_symlink() {
        return Err(Failure::Store(TaskStoreError::InvalidInput(
            "dispatch database path must not traverse a symlink".into(),
        )));
    }
    if !metadata.is_file() {
        return Err(Failure::Store(TaskStoreError::InvalidInput(
            "dispatch database files must be regular files".into(),
        )));
    }
    Ok(())
}

fn require_dispatch_schema(connection: &Connection) -> Result<(), Failure> {
    let found: u32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found > DISPATCH_SCHEMA_VERSION {
        return Err(Failure::Store(TaskStoreError::UnsupportedSchema {
            found,
            supported: DISPATCH_SCHEMA_VERSION,
        }));
    }
    if found != DISPATCH_SCHEMA_VERSION {
        return Err(Failure::Store(TaskStoreError::CorruptData(format!(
            "database is not a dispatch database at schema {DISPATCH_SCHEMA_VERSION}"
        ))));
    }
    Ok(())
}

fn open_readonly_schedule_connection<'lock>(
    path: &Path,
    guard: MutexGuard<'lock, ()>,
) -> Result<ReadOnlyListConnection<'lock>, Failure> {
    reject_symlink_database(path)?;
    // Open strictly read-only without CREATE or URI parsing so this path
    // matches `SqliteDispatchStore::open` literal path semantics, refuses
    // symlinks, and never mutates or recreates the database file.
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_FULL_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "query_only", true)?;
    require_dispatch_schema(&connection)?;
    Ok(ReadOnlyListConnection {
        connection,
        _guard: guard,
    })
}

fn list_schedules(
    store: &SqliteDispatchStore,
    owner: &str,
) -> Result<Vec<ScheduleRecord>, Failure> {
    let lock = readonly_list_lock(store.path())?;
    let guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Reject a bad owner and re-verify database files/schema via the store first.
    store.get_schedule(owner, OWNER_PROBE_ID)?;
    let connection = open_readonly_schedule_connection(store.path(), guard)?;
    let mut statement = connection.prepare(
        "SELECT owner, id, interval_secs, next_due_at_ms, enabled, max_concurrency, \
                in_flight, trigger_count, last_triggered_at_ms, revision, updated_at_ms \
         FROM work_schedules WHERE owner = ?1 ORDER BY id ASC",
    )?;
    let rows = statement.query_map(params![owner], row_to_schedule)?;
    let mut schedules = Vec::new();
    for row in rows {
        schedules.push(row?);
    }
    Ok(schedules)
}

fn row_to_schedule(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScheduleRecord> {
    Ok(ScheduleRecord {
        owner: row.get(0)?,
        id: row.get(1)?,
        interval_secs: u64_column(row, 2)?,
        next_due_at: timestamp(row, 3)?,
        enabled: row.get(4)?,
        max_concurrency: row.get(5)?,
        in_flight: row.get(6)?,
        trigger_count: u64_column(row, 7)?,
        last_triggered_at: optional_timestamp(row, 8)?,
        revision: u64_column(row, 9)?,
        updated_at: timestamp(row, 10)?,
    })
}

fn u64_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn timestamp(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<DateTime<Utc>> {
    let value: i64 = row.get(index)?;
    DateTime::<Utc>::from_timestamp_millis(value)
        .ok_or(rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn optional_timestamp(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<Option<DateTime<Utc>>> {
    let value: Option<i64> = row.get(index)?;
    value
        .map(|value| {
            DateTime::<Utc>::from_timestamp_millis(value)
                .ok_or(rusqlite::Error::IntegralValueOutOfRange(index, value))
        })
        .transpose()
}

fn open_store(db: Option<PathBuf>) -> Result<(SqliteDispatchStore, String), Failure> {
    let path = dispatch_path(db)?;
    let store = SqliteDispatchStore::open(&path)?;
    Ok((store, path.to_string_lossy().into_owned()))
}

fn dispatch_path(explicit: Option<PathBuf>) -> Result<PathBuf, Failure> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(Failure::Usage("--db must not be empty".into()));
        }
        return Ok(path);
    }
    let paths = StoragePaths::resolve().map_err(|error| {
        Failure::Usage(format!(
            "could not resolve the Vyane data directory: {error:#}"
        ))
    })?;
    Ok(paths.data_dir.join(DISPATCH_DB_FILE))
}

fn parse_ttl(secs: i64) -> Result<TimeDelta, Failure> {
    if secs <= 0 || secs > MAX_TTL_SECS {
        return Err(Failure::Usage(
            "lease duration must be positive and at most seven days".into(),
        ));
    }
    Ok(TimeDelta::seconds(secs))
}

fn parse_interval(secs: i64) -> Result<i64, Failure> {
    if secs <= 0 {
        return Err(Failure::Usage(
            "schedule interval must be a positive number of seconds".into(),
        ));
    }
    if secs > vyane_task::MAX_SCHEDULE_INTERVAL_SECS {
        return Err(Failure::Usage(format!(
            "schedule interval exceeds {} seconds",
            vyane_task::MAX_SCHEDULE_INTERVAL_SECS
        )));
    }
    Ok(secs)
}

fn parse_concurrency(value: u32) -> Result<u32, Failure> {
    if value == 0 || value > vyane_task::MAX_SCHEDULE_CONCURRENCY {
        return Err(Failure::Usage(format!(
            "schedule max concurrency must be between 1 and {}",
            vyane_task::MAX_SCHEDULE_CONCURRENCY
        )));
    }
    Ok(value)
}

fn parse_due_limit(value: u64) -> Result<usize, Failure> {
    if value == 0 || value > MAX_DUE_LIMIT {
        return Err(Failure::Usage(
            "due schedule limit must be between 1 and 1000".into(),
        ));
    }
    usize::try_from(value)
        .map_err(|_| Failure::Usage("due schedule limit must be between 1 and 1000".into()))
}

fn resolve_now(raw: Option<&str>) -> Result<DateTime<Utc>, Failure> {
    match raw {
        None => Ok(Utc::now()),
        Some(raw) => parse_rfc3339(raw, "--now"),
    }
}

fn parse_rfc3339(raw: &str, flag: &str) -> Result<DateTime<Utc>, Failure> {
    if raw.trim().is_empty() {
        return Err(Failure::Usage(format!(
            "{flag} must be an RFC3339 timestamp"
        )));
    }
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Failure::Usage(format!("{flag} must be an RFC3339 timestamp")))
}

fn lease_rendered(verb: &str, lease: &WorkLease, db: &str) -> Rendered {
    let holder = lease.holder.as_deref().unwrap_or("-");
    let expires = lease
        .expires_at
        .map(stamp)
        .unwrap_or_else(|| "-".to_string());
    Rendered {
        human: format!(
            "{verb} {} epoch {} holder {} expires {expires}",
            safe(&lease.work_id),
            lease.lease_epoch,
            safe(holder),
        ),
        json: json!({
            "status": "success",
            "lease": lease,
            "db": db,
        }),
    }
}

fn expire_line(ids: &[String]) -> String {
    if ids.is_empty() {
        return "expired 0".to_string();
    }
    let shown = ids.iter().map(|id| safe(id)).collect::<Vec<_>>().join(" ");
    format!("expired {}: {shown}", ids.len())
}

fn schedule_rendered(verb: &str, record: &ScheduleRecord, db: &str) -> Rendered {
    Rendered {
        human: schedule_line(verb, record),
        json: json!({
            "status": "success",
            "schedule": record,
            "db": db,
        }),
    }
}

fn schedule_list_rendered(
    verb: &str,
    schedules: &[ScheduleRecord],
    db: &str,
    empty: &str,
) -> Rendered {
    let human = if schedules.is_empty() {
        empty.to_string()
    } else {
        schedules
            .iter()
            .map(|record| schedule_line(verb, record))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let count = schedules.len();
    Rendered {
        human,
        json: json!({
            "status": "success",
            "schedules": schedules,
            "count": count,
            "db": db,
        }),
    }
}

fn schedule_line(verb: &str, record: &ScheduleRecord) -> String {
    format!(
        "{verb} {} interval {}s due {} enabled {} in_flight {} revision {}",
        safe(&record.id),
        record.interval_secs,
        stamp(record.next_due_at),
        record.enabled,
        record.in_flight,
        record.revision,
    )
}

fn stamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn safe(value: &str) -> String {
    value.chars().flat_map(char::escape_default).collect()
}

fn write_success(json: bool, rendered: &Rendered) -> Result<ExitCode> {
    if json {
        print_json(&rendered.json)?;
    } else {
        println!("{}", rendered.human);
    }
    Ok(ExitCode::SUCCESS)
}

fn write_failure(json: bool, error: &Failure) -> Result<ExitCode> {
    match error {
        Failure::Store(store) => {
            eprintln!(
                "{}",
                crate::output::format_task_store_error_kind_line(store)
            );
        }
        Failure::Usage(_) => eprintln!("task dispatch: invalid_input"),
    }
    eprintln!("{}", safe(&error.message()));
    if json {
        print_json(&json!({
            "status": "error",
            "error": {
                "code": error.code(),
                "message": error.message(),
            }
        }))?;
    }
    Ok(ExitCode::from(2))
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer(&mut stdout, value).context("write JSON response")?;
    stdout.write_all(b"\n").context("finish JSON response")?;
    stdout.flush().context("flush JSON response")
}

fn lease_wants_json(command: &TaskLeaseCommand) -> bool {
    lease_common(command).json
}

fn schedule_wants_json(command: &TaskScheduleCommand) -> bool {
    schedule_common(command).json
}

fn lease_common(command: &TaskLeaseCommand) -> &DispatchStoreArgs {
    match command {
        TaskLeaseCommand::Claim(args) => &args.common,
        TaskLeaseCommand::Heartbeat(args) => &args.common,
        TaskLeaseCommand::Handoff(args) => &args.common,
        TaskLeaseCommand::Release(args) => &args.common,
        TaskLeaseCommand::Expire(args) => &args.common,
    }
}

fn schedule_common(command: &TaskScheduleCommand) -> &DispatchStoreArgs {
    match command {
        TaskScheduleCommand::Add(args) => &args.common,
        TaskScheduleCommand::List(args) => &args.common,
        TaskScheduleCommand::Due(args) => &args.common,
        TaskScheduleCommand::Trigger(args) => &args.common,
        TaskScheduleCommand::Finish(args) => &args.common,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use chrono::{TimeZone as _, Utc};

    use super::*;

    fn moment(offset: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + offset, 0).unwrap()
    }

    #[test]
    fn readonly_list_lock_shares_canonical_key_across_aliased_paths() {
        let dir = crate::test_support::private_tempdir();
        let direct = dir.path().join("dispatch.db");
        let aliased = dir.path().join(".").join("dispatch.db");
        let other = dir.path().join("other.db");

        let lock_direct = readonly_list_lock(&direct).ok().unwrap();
        let lock_aliased = readonly_list_lock(&aliased).ok().unwrap();
        let lock_other = readonly_list_lock(&other).ok().unwrap();

        assert!(Arc::ptr_eq(&lock_direct, &lock_aliased));
        assert!(!Arc::ptr_eq(&lock_direct, &lock_other));

        let weak = Arc::downgrade(&lock_direct);
        drop(lock_direct);
        drop(lock_aliased);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn readonly_schedule_connection_does_not_create_missing_file() {
        let dir = crate::test_support::private_tempdir();
        let missing = dir.path().join("missing-dispatch.db");
        let lock = readonly_list_lock(&missing).ok().unwrap();
        let guard = lock.lock().unwrap();

        let err = match open_readonly_schedule_connection(&missing, guard) {
            Ok(_) => panic!("missing database must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code(), "io");
        assert!(!missing.exists(), "read-only open must not create the file");
    }

    #[cfg(unix)]
    #[test]
    fn readonly_schedule_connection_rejects_symlink() {
        let dir = crate::test_support::private_tempdir();
        let db = dir.path().join("dispatch.db");
        SqliteDispatchStore::open(&db).unwrap();
        let link = dir.path().join("dispatch-link.db");
        std::os::unix::fs::symlink(&db, &link).unwrap();

        let lock = readonly_list_lock(&link).ok().unwrap();
        let guard = lock.lock().unwrap();
        let err = match open_readonly_schedule_connection(&link, guard) {
            Ok(_) => panic!("symlink database must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code(), "invalid_input");
    }

    #[test]
    fn readonly_schedule_connection_rejects_mismatched_schema() {
        let dir = crate::test_support::private_tempdir();
        let unversioned = dir.path().join("unversioned.db");
        {
            let conn = Connection::open(&unversioned).unwrap();
            conn.execute_batch("CREATE TABLE dummy (id INTEGER);")
                .unwrap();
        }
        let lock = readonly_list_lock(&unversioned).ok().unwrap();
        let err = match open_readonly_schedule_connection(&unversioned, lock.lock().unwrap()) {
            Ok(_) => panic!("unversioned database must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code(), "corrupt_data");

        let future = dir.path().join("future.db");
        {
            let conn = Connection::open(&future).unwrap();
            conn.pragma_update(None, "user_version", DISPATCH_SCHEMA_VERSION + 1)
                .unwrap();
        }
        let lock = readonly_list_lock(&future).ok().unwrap();
        let err = match open_readonly_schedule_connection(&future, lock.lock().unwrap()) {
            Ok(_) => panic!("future schema database must fail"),
            Err(err) => err,
        };
        assert_eq!(err.code(), "unsupported_schema");
    }

    #[test]
    fn list_schedules_reads_all_owner_states_and_keeps_store_usable() {
        let dir = crate::test_support::private_tempdir();
        let db = dir.path().join("dispatch.db");
        let store = SqliteDispatchStore::open(&db).unwrap();

        store
            .create_schedule(
                "local",
                ScheduleSpec::new("zeta", 60, moment(100)),
                moment(0),
            )
            .unwrap();
        let mut disabled = ScheduleSpec::new("alpha", 30, moment(0));
        disabled.enabled = false;
        store.create_schedule("local", disabled, moment(0)).unwrap();
        store
            .create_schedule("local", ScheduleSpec::new("busy", 60, moment(0)), moment(0))
            .unwrap();
        store.mark_triggered("local", "busy", 0, moment(0)).unwrap();
        store
            .create_schedule(
                "other",
                ScheduleSpec::new("hidden", 60, moment(0)),
                moment(0),
            )
            .unwrap();

        let listed = list_schedules(&store, "local").ok().unwrap();
        let ids: Vec<&str> = listed.iter().map(|record| record.id.as_str()).collect();
        assert_eq!(ids, vec!["alpha", "busy", "zeta"]);
        assert!(!listed[0].enabled);
        assert_eq!(listed[1].in_flight, 1);

        // Subsequent writes and re-opens through SqliteDispatchStore must succeed
        // cleanly (preserving private permissions and WAL integrity).
        store
            .create_schedule(
                "local",
                ScheduleSpec::new("after", 60, moment(0)),
                moment(1),
            )
            .unwrap();
        let reopened = SqliteDispatchStore::open(&db).unwrap();
        let listed_after = list_schedules(&reopened, "local").ok().unwrap();
        assert_eq!(listed_after.len(), 4);
    }

    #[test]
    fn list_schedules_treats_uri_like_filename_literally() {
        let dir = crate::test_support::private_tempdir();
        let names: &[&str] = {
            #[cfg(unix)]
            {
                &["dispatch#1.db", "file:dispatch.db?mode=memory"]
            }
            #[cfg(not(unix))]
            {
                &["dispatch#1.db"]
            }
        };
        for name in names {
            let db = dir.path().join(name);
            let store = SqliteDispatchStore::open(&db).unwrap();
            store
                .create_schedule("local", ScheduleSpec::new("job", 60, moment(0)), moment(0))
                .unwrap();

            let listed = list_schedules(&store, "local").ok().unwrap();
            assert_eq!(listed.len(), 1, "filename {name}");
            assert_eq!(listed[0].id, "job", "filename {name}");
        }
    }

    #[test]
    fn concurrent_list_schedules_calls_serialize_cleanly() {
        let dir = crate::test_support::private_tempdir();
        let direct = dir.path().join("dispatch.db");
        let aliased = dir.path().join(".").join("dispatch.db");
        let store = SqliteDispatchStore::open(&direct).unwrap();
        store
            .create_schedule("local", ScheduleSpec::new("a", 60, moment(0)), moment(0))
            .unwrap();
        store
            .create_schedule("local", ScheduleSpec::new("b", 60, moment(0)), moment(0))
            .unwrap();
        let aliased_store = SqliteDispatchStore::open(&aliased).unwrap();

        let threads = 6;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for index in 0..threads {
            let barrier = Arc::clone(&barrier);
            let store = if index % 2 == 0 {
                store.clone()
            } else {
                aliased_store.clone()
            };
            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..20 {
                    let rows = list_schedules(&store, "local").ok().unwrap();
                    assert_eq!(rows.len(), 2);
                    assert_eq!(rows[0].id, "a");
                    assert_eq!(rows[1].id, "b");
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }
}
