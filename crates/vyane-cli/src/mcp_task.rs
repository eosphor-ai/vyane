//! Background-task port for the `vyane mcp` server.
//!
//! The MCP task tools manage the same detached dispatch tasks as
//! `vyane task list/status/cancel`: durable rows owned by the local owner,
//! kind `dispatch`, origin `cli_detached`. Any other row, including another
//! owner's, is reported as not found.
//!
//! Reads use the same reconciliation as `vyane task status`. A read never
//! creates the task database. Cancellation runs `vyane task cancel <id>` as a
//! child of this binary, so the identity-verified cancel path stays the single
//! implementation. The child gets null stdio: the stdio MCP transport is never
//! touched and its diagnostics, which may name local paths, are not returned.
//! The child is bounded by [`CANCEL_CHILD_TIMEOUT`]; on timeout only that
//! child is killed and reaped.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use vyane_mcp::{
    TaskCancelView, TaskControl, TaskControlError, TaskControlFuture, TaskListPage, TaskView,
};
use vyane_task::{
    SqliteTaskStore, TaskKind, TaskOrigin, TaskQuery, TaskRecord, TaskState, TaskStore,
};

use crate::app::StoragePaths;
use crate::command::{is_local_detached_dispatch, reconcile_detached_process};
use crate::task::LOCAL_TASK_OWNER;
use crate::task::store::TaskPaths;

/// Upper bound for one `vyane task cancel` child. The CLI path's own graceful,
/// settlement, forced-cleanup and finalization waits add up to well under
/// half of this, so only a stuck child reaches it.
const CANCEL_CHILD_TIMEOUT: Duration = Duration::from_secs(60);
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// [`TaskControl`] over this machine's detached dispatch tasks. Storage is
/// resolved on each call, never at construction.
#[derive(Debug, Default)]
pub(crate) struct DetachedTaskControl;

impl TaskControl for DetachedTaskControl {
    fn list(&self, limit: usize) -> TaskControlFuture<'_, Result<TaskListPage, TaskControlError>> {
        Box::pin(run_blocking(move || list_tasks(limit)))
    }

    fn status(&self, id: String) -> TaskControlFuture<'_, Result<TaskView, TaskControlError>> {
        Box::pin(run_blocking(move || task_status(&id)))
    }

    fn cancel(
        &self,
        id: String,
    ) -> TaskControlFuture<'_, Result<TaskCancelView, TaskControlError>> {
        Box::pin(run_blocking(move || cancel_task(&id)))
    }
}

async fn run_blocking<T, F>(operation: F) -> Result<T, TaskControlError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, TaskControlError> + Send + 'static,
{
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| TaskControlError::Internal)?
}

/// Open the task store only when it already exists.
fn existing_store() -> Result<Option<(SqliteTaskStore, StoragePaths, PathBuf)>, TaskControlError> {
    let (storage, tasks_dir) =
        crate::app::resolve_paths_with_tasks().map_err(|_| TaskControlError::Unavailable)?;
    let db = storage.task_metadata_db_path();
    if !db.is_file() {
        return Ok(None);
    }
    let store = SqliteTaskStore::open(db).map_err(|_| TaskControlError::Unavailable)?;
    Ok(Some((store, storage, tasks_dir)))
}

fn owned_task(store: &SqliteTaskStore, id: &str) -> Result<TaskRecord, TaskControlError> {
    match store.get(LOCAL_TASK_OWNER, id) {
        Ok(Some(record)) if is_local_detached_dispatch(&record) => Ok(record),
        Ok(_) => Err(TaskControlError::NotFound),
        Err(_) => Err(TaskControlError::Internal),
    }
}

fn reconciled(
    store: &SqliteTaskStore,
    storage: &StoragePaths,
    tasks_dir: &Path,
    record: TaskRecord,
) -> Result<TaskRecord, TaskControlError> {
    let paths = TaskPaths::new(tasks_dir, &record.id);
    reconcile_detached_process(store, storage, &paths, record)
        .map_err(|_| TaskControlError::Internal)
}

/// The newest `limit` detached dispatch tasks. The store lists newest first,
/// so this reads at most `limit + 1` matching rows (one more only to tell
/// whether older ones exist) and reconciles only the rows it returns.
fn list_tasks(limit: usize) -> Result<TaskListPage, TaskControlError> {
    let Some((store, storage, tasks_dir)) = existing_store()? else {
        return Ok(TaskListPage {
            items: Vec::new(),
            truncated: false,
        });
    };
    let mut query = TaskQuery {
        kinds: vec![TaskKind::Dispatch],
        origins: vec![TaskOrigin::CliDetached],
        limit: limit + 1,
        ..TaskQuery::default()
    };
    let mut records = Vec::with_capacity(limit + 1);
    while records.len() <= limit {
        let page = store
            .list(LOCAL_TASK_OWNER, &query)
            .map_err(|_| TaskControlError::Internal)?;
        records.extend(page.items.into_iter().filter(is_local_detached_dispatch));
        let Some(cursor) = page.next_cursor else {
            break;
        };
        query.cursor = Some(cursor);
    }
    let truncated = records.len() > limit;
    records.truncate(limit);
    let items = records
        .into_iter()
        .map(|record| reconciled(&store, &storage, &tasks_dir, record).map(task_view))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(TaskListPage { items, truncated })
}

fn task_status(id: &str) -> Result<TaskView, TaskControlError> {
    let Some((store, storage, tasks_dir)) = existing_store()? else {
        return Err(TaskControlError::NotFound);
    };
    let record = owned_task(&store, id)?;
    Ok(task_view(reconciled(&store, &storage, &tasks_dir, record)?))
}

fn cancel_task(id: &str) -> Result<TaskCancelView, TaskControlError> {
    let Some((store, storage, tasks_dir)) = existing_store()? else {
        return Err(TaskControlError::NotFound);
    };
    // Refuse a foreign or unknown id here, before any process starts.
    owned_task(&store, id)?;
    let child = cli_cancel_command(id)?
        .spawn()
        .map_err(|_| TaskControlError::Unavailable)?;
    if wait_bounded(child, CANCEL_CHILD_TIMEOUT)?.is_none() {
        return Err(TaskControlError::CancelTimedOut);
    }
    // The child's exit status is not the answer: report what is stored now,
    // reconciled the same way as a status read.
    let task = reconciled(&store, &storage, &tasks_dir, owned_task(&store, id)?)?;
    Ok(TaskCancelView {
        confirmed: matches!(task.state, TaskState::Cancelled | TaskState::Interrupted),
        task: task_view(task),
    })
}

/// `vyane task cancel <id>` from this same executable, with null stdio.
fn cli_cancel_command(id: &str) -> Result<Command, TaskControlError> {
    let executable = std::env::current_exe().map_err(|_| TaskControlError::Unavailable)?;
    let mut command = Command::new(executable);
    command
        .args(["task", "cancel", id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(command)
}

/// Wait for `child` at most `timeout`. On timeout, kill and reap exactly this
/// child (its handle is still unreaped, so its id cannot have been reused) and
/// return `None`.
fn wait_bounded(
    mut child: Child,
    timeout: Duration,
) -> Result<Option<ExitStatus>, TaskControlError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| TaskControlError::Internal)? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(CHILD_POLL_INTERVAL);
    }
}

fn task_view(record: TaskRecord) -> TaskView {
    TaskView {
        id: record.id,
        task_digest: record.task_digest,
        target: record.target_key,
        state: record.state,
        created_at: record.created_at,
        started_at: record.started_at,
        updated_at: record.updated_at,
        finished_at: record.finished_at,
        revision: record.revision,
        ledger_run_id: record.ledger_run_id,
        failure_code: record.failure_code,
        persistence: record
            .persistence
            .as_ref()
            .map(crate::output::dispatch_persistence_from_task),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A child that runs for about `seconds` seconds and needs no shell.
    fn child_for(seconds: u32) -> Command {
        #[cfg(windows)]
        let mut command = {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            let mut command = Command::new(PathBuf::from(root).join("System32").join("ping.exe"));
            command.args(["-n", &(seconds + 1).to_string(), "127.0.0.1"]);
            command
        };
        #[cfg(not(windows))]
        let mut command = {
            let mut command = Command::new("sleep");
            command.arg(seconds.to_string());
            command
        };
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }

    #[test]
    fn a_child_past_its_time_limit_is_killed_and_reaped() {
        let started = Instant::now();
        let outcome =
            wait_bounded(child_for(60).spawn().unwrap(), Duration::from_millis(300)).unwrap();
        assert!(outcome.is_none(), "the child must be reported as timed out");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_child_that_exits_in_time_reports_its_status() {
        let outcome = wait_bounded(child_for(0).spawn().unwrap(), Duration::from_secs(30)).unwrap();
        assert!(outcome.is_some());
    }
}
