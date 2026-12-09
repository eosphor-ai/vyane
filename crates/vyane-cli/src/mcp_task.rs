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

use std::path::PathBuf;
use std::process::{Command, Stdio};

use vyane_mcp::{TaskCancelView, TaskControl, TaskControlError, TaskControlFuture, TaskView};
use vyane_task::{SqliteTaskStore, TaskRecord, TaskStore};

use crate::command::{
    is_local_detached_dispatch, list_all_local_tasks, reconcile_detached_process,
};
use crate::task::LOCAL_TASK_OWNER;
use crate::task::store::TaskPaths;

/// [`TaskControl`] over this machine's detached dispatch tasks. Storage is
/// resolved on each call, never at construction.
#[derive(Debug, Default)]
pub(crate) struct DetachedTaskControl;

impl TaskControl for DetachedTaskControl {
    fn list(&self) -> TaskControlFuture<'_, Result<Vec<TaskView>, TaskControlError>> {
        Box::pin(run_blocking(list_tasks))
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
fn existing_store() -> Result<Option<(SqliteTaskStore, PathBuf)>, TaskControlError> {
    let (storage, tasks_dir) =
        crate::app::resolve_paths_with_tasks().map_err(|_| TaskControlError::Unavailable)?;
    let db = storage.task_metadata_db_path();
    if !db.is_file() {
        return Ok(None);
    }
    let store = SqliteTaskStore::open(db).map_err(|_| TaskControlError::Unavailable)?;
    Ok(Some((store, tasks_dir)))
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
    tasks_dir: &std::path::Path,
    record: TaskRecord,
) -> Result<TaskRecord, TaskControlError> {
    let paths = TaskPaths::new(tasks_dir, &record.id);
    reconcile_detached_process(store, &paths, record).map_err(|_| TaskControlError::Internal)
}

fn list_tasks() -> Result<Vec<TaskView>, TaskControlError> {
    let Some((store, tasks_dir)) = existing_store()? else {
        return Ok(Vec::new());
    };
    let records = list_all_local_tasks(&store).map_err(|_| TaskControlError::Internal)?;
    let mut views = Vec::new();
    for record in records.into_iter().filter(is_local_detached_dispatch) {
        views.push(task_view(reconciled(&store, &tasks_dir, record)?));
    }
    views.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.id.cmp(&left.id))
    });
    Ok(views)
}

fn task_status(id: &str) -> Result<TaskView, TaskControlError> {
    let Some((store, tasks_dir)) = existing_store()? else {
        return Err(TaskControlError::NotFound);
    };
    let record = owned_task(&store, id)?;
    Ok(task_view(reconciled(&store, &tasks_dir, record)?))
}

fn cancel_task(id: &str) -> Result<TaskCancelView, TaskControlError> {
    let Some((store, _)) = existing_store()? else {
        return Err(TaskControlError::NotFound);
    };
    // Refuse a foreign or unknown id here, before any process starts.
    owned_task(&store, id)?;
    let confirmed = run_cli_cancel(id)?;
    let record = owned_task(&store, id)?;
    Ok(TaskCancelView {
        confirmed,
        task: task_view(record),
    })
}

/// Run `vyane task cancel <id>` and report whether it exited successfully.
fn run_cli_cancel(id: &str) -> Result<bool, TaskControlError> {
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
    let status = command
        .status()
        .map_err(|_| TaskControlError::Unavailable)?;
    Ok(status.success())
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
