//! Resident SQLite storage engine for Vyane.
//!
//! `vyane-store` provides a process-wide [`Weak`](std::sync::Weak) registry of
//! resident [`SqliteEngine`] instances keyed by canonical database file paths.
//! Each database gets:
//!
//! - a dedicated read-write connection with configurable durability (default FULL)
//!   and WAL journal mode, backed by a lazy writer thread with automatic
//!   `SAVEPOINT`-isolated group commit;
//! - a bounded pool of read-only WAL connections (`PRAGMA query_only = ON`,
//!   `mmap_size`, `prepare_cached` statement caching) for lock-free concurrent
//!   snapshot reads; and
//! - strict at-rest path, symlink/junction, and private-permission validation.
//!
//! At-rest checks run when an engine opens or attaches, and on hot paths at
//! most once per [`EngineConfig::security_recheck_interval`] (immediately
//! after any failed check). A database deleted or, on Unix, replaced at its
//! path (a different `(dev, ino)`) makes the resident engine fail closed on
//! its next recheck; every handle must be dropped before the path can be
//! opened again. Windows refuses to delete or replace a file that SQLite holds
//! open, so replacement cannot happen there while an engine is resident.

mod engine;
mod error;
pub mod path;
pub mod pragma;
#[cfg(test)]
mod test_support;
mod writer;

pub use engine::{ExclusiveConnectionGuard, SchemaSpec, SqliteEngine, process_lifecycle_lock};
pub use error::{Result, StoreError};
pub use path::{
    DATABASE_CREATE_PREFIX, DatabaseHeader, SQLITE_HEADER_LEN, SQLITE_HEADER_MAGIC,
    canonical_db_key, open_database, open_readonly_database, parse_database_header,
    prepare_database_path, read_database_header, regular_database_file_exists, sqlite_sidecar,
    validate_database_files, validate_database_files_strict, validate_path_strict,
};
pub use pragma::{
    BUSY_TIMEOUT, DEFAULT_CACHE_SIZE_KIB, DEFAULT_MAX_READERS, DEFAULT_MAX_WRITE_BATCH,
    DEFAULT_MMAP_SIZE, DEFAULT_SECURITY_RECHECK_INTERVAL, Durability, EngineConfig, application_id,
    configure_reader_connection, configure_writer_connection, enable_wal, user_version,
};
