//! Optional port for the background-task tools (`vyane_task_list`,
//! `vyane_task_status`, `vyane_task_cancel`).
//!
//! The process that owns the task store implements [`TaskControl`] and
//! injects it with [`crate::VyaneMcpServer::with_task_control`]. This crate
//! never opens the task database, resolves storage paths, or signals a
//! process itself. Views are owner-scoped by the implementation and carry no
//! task text, system prompt, workdir, label, path, or raw error.

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use serde::Serialize;
use vyane_kernel::DispatchPersistence;
use vyane_task::{FailureCode, TaskState};

/// Boxed future used by the object-safe task control boundary.
pub type TaskControlFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Background-task control supplied by the embedding process.
///
/// Every method is scoped to the caller's owner. A task that does not exist,
/// belongs to another owner, or is not a background dispatch task is
/// [`TaskControlError::NotFound`]; the implementation must not distinguish
/// these cases.
pub trait TaskControl: Send + Sync {
    /// List at most `limit` of the caller's background dispatch tasks, newest
    /// first. `limit` is between 1 and [`MAX_TASK_LIST_LIMIT`].
    fn list(&self, limit: usize) -> TaskControlFuture<'_, Result<TaskListPage, TaskControlError>>;

    /// Read one task. `id` is a canonical lowercase UUID.
    fn status(&self, id: String) -> TaskControlFuture<'_, Result<TaskView, TaskControlError>>;

    /// Request cancellation through the embedding process's verified cancel
    /// path, bounded in time, and return the task as stored afterwards. `id`
    /// is a canonical lowercase UUID.
    fn cancel(&self, id: String)
    -> TaskControlFuture<'_, Result<TaskCancelView, TaskControlError>>;
}

/// Secret-free task metadata, matching the REST `/v1/tasks` entry shape.
///
/// `task_digest` is a digest, never the task text; `target` is the selector or
/// resolved profile key, never a path.
#[derive(Debug, Clone, Serialize)]
pub struct TaskView {
    pub id: String,
    pub task_digest: String,
    pub target: String,
    pub state: TaskState,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<FailureCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistence: Option<DispatchPersistence>,
}

/// Default number of tasks `vyane_task_list` returns.
pub const DEFAULT_TASK_LIST_LIMIT: usize = 50;

/// Largest `limit` `vyane_task_list` accepts. With bounded task views this
/// keeps every page far below the tool output cap.
pub const MAX_TASK_LIST_LIMIT: usize = 200;

/// One newest-first page of tasks.
#[derive(Debug, Clone, Serialize)]
pub struct TaskListPage {
    pub items: Vec<TaskView>,
    /// True when older tasks exist beyond this page.
    pub truncated: bool,
}

/// Result of one cancellation request.
#[derive(Debug, Clone, Serialize)]
pub struct TaskCancelView {
    /// True when the stored task state after the request is `cancelled` or
    /// `interrupted`. False otherwise, for example when the task had already
    /// finished or the verified cancel path refused to signal; `task` shows
    /// the stored state either way.
    pub confirmed: bool,
    pub task: TaskView,
}

/// Closed error taxonomy for task control. Source messages never cross it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskControlError {
    /// No such task for this owner.
    NotFound,
    /// The task store or the cancel path is unavailable.
    Unavailable,
    /// The cancel path did not finish within its time limit and was stopped.
    CancelTimedOut,
    /// Any other failure.
    Internal,
}

impl TaskControlError {
    /// Stable snake_case token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
            Self::CancelTimedOut => "cancel_timed_out",
            Self::Internal => "internal",
        }
    }
}

impl std::fmt::Display for TaskControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotFound => "task was not found",
            Self::Unavailable => "task control is unavailable",
            Self::CancelTimedOut => "task cancellation did not finish within its time limit",
            Self::Internal => "task operation failed",
        })
    }
}

impl std::error::Error for TaskControlError {}

/// Whether `id` is a canonical lowercase hyphenated UUID (8-4-4-4-12).
pub(crate) fn is_canonical_task_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

#[cfg(test)]
mod tests {
    use super::is_canonical_task_id;

    #[test]
    fn task_ids_must_be_canonical_lowercase_uuids() {
        assert!(is_canonical_task_id("0190f5a2-7c1e-7a3b-9c4d-5e6f7a8b9c0d"));
        for rejected in [
            "",
            "0190F5A2-7C1E-7A3B-9C4D-5E6F7A8B9C0D",
            "0190f5a2c7c1e-7a3b-9c4d-5e6f7a8b9c0d",
            "0190f5a2-7c1e-7a3b-9c4d-5e6f7a8b9c0",
            "../../etc/passwd-aaaa-bbbb-cccc-dddd",
            "0190f5a2-7c1e-7a3b-9c4d-5e6f7a8b9c0g",
        ] {
            assert!(!is_canonical_task_id(rejected), "{rejected}");
        }
    }
}
