//! Tracing init + re-exports of the service-layer config/runtime types.
//!
//! The config loading, runtime assembly, and executor factory now live in
//! `vyane-service` so the REST API and MCP server share them. The CLI keeps
//! thin re-exports here so `command.rs` and `task/` callers are unchanged.

pub use vyane_service::{LoadedConfig, Runtime, StoragePaths, load_config};

use crate::task::spawn::RollingLog;
use std::io::{self, Write};
use std::sync::{Mutex, OnceLock};

static LOG: OnceLock<Mutex<RollingLog>> = OnceLock::new();

pub(crate) fn install_log(path: &std::path::Path) -> anyhow::Result<()> {
    LOG.set(Mutex::new(RollingLog::open(path)?))
        .map_err(|_| anyhow::anyhow!("diagnostic log already installed"))
}

struct TraceWriter;

impl Write for TraceWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(log) = LOG.get() {
            log.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .write(bytes)
        } else {
            io::stderr().write(bytes)
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        if let Some(log) = LOG.get() {
            log.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .flush()
        } else {
            io::stderr().flush()
        }
    }
}

pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(|| TraceWriter)
        .try_init();
}

/// Resolve storage paths and derive the CLI-only `tasks_dir` in one step.
/// The detached-worker task layout (`<data_dir>/tasks`) is a CLI concern —
/// the REST API and MCP server don't manage detached runs.
pub fn resolve_paths_with_tasks() -> anyhow::Result<(StoragePaths, std::path::PathBuf)> {
    let paths = StoragePaths::resolve()?;
    let tasks_dir = crate::task::tasks_root(&paths.data_dir);
    Ok((paths, tasks_dir))
}
