use std::time::{Duration, Instant};

use rusqlite::{Connection, ErrorCode};

use crate::{Result, StoreError};

/// Default busy timeout applied to every SQLite connection.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default memory-mapped I/O window per connection (64 MiB).
pub const DEFAULT_MMAP_SIZE: i64 = 64 * 1024 * 1024;

/// Default SQLite page cache size in KiB (negative values mean KiB in SQLite).
pub const DEFAULT_CACHE_SIZE_KIB: i64 = -16_384;

/// Default maximum pooled WAL read connections per resident engine.
pub const DEFAULT_MAX_READERS: usize = 4;

/// Default maximum queued write operations coalesced into one group-commit batch.
pub const DEFAULT_MAX_WRITE_BATCH: usize = 32;

/// Default interval between periodic at-rest file security re-validations on hot
/// steady-state operations. Failed `open()` calls also force immediate
/// re-validation regardless of this interval.
pub const DEFAULT_SECURITY_RECHECK_INTERVAL: Duration = Duration::from_millis(20);

/// Tuning options for a resident [`crate::SqliteEngine`].
///
/// Write durability is fixed at `PRAGMA synchronous = FULL` and cannot be
/// weakened through configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    pub busy_timeout: Duration,
    pub mmap_size: i64,
    pub cache_size_kib: i64,
    pub max_readers: usize,
    pub max_write_batch: usize,
    pub security_recheck_interval: Duration,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            busy_timeout: BUSY_TIMEOUT,
            mmap_size: DEFAULT_MMAP_SIZE,
            cache_size_kib: DEFAULT_CACHE_SIZE_KIB,
            max_readers: DEFAULT_MAX_READERS,
            max_write_batch: DEFAULT_MAX_WRITE_BATCH,
            security_recheck_interval: DEFAULT_SECURITY_RECHECK_INTERVAL,
        }
    }
}

/// Configure a read-write connection with mandatory durability and performance
/// pragmas.
///
/// `PRAGMA synchronous = FULL` and `PRAGMA foreign_keys = ON` are always
/// enforced.
pub fn configure_writer_connection(connection: &Connection, config: &EngineConfig) -> Result<()> {
    connection.busy_timeout(config.busy_timeout)?;
    connection.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = {};",
        config.cache_size_kib
    ))?;
    if config.mmap_size > 0 {
        // Advisory: SQLite clamps mmap_size to platform limits or 0 when disabled.
        let _ = connection.pragma_update(None, "mmap_size", config.mmap_size);
    }
    Ok(())
}

/// Configure a pooled WAL read-only connection.
pub fn configure_reader_connection(connection: &Connection, config: &EngineConfig) -> Result<()> {
    connection.busy_timeout(config.busy_timeout)?;
    connection.execute_batch(&format!(
        "PRAGMA query_only = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = {};",
        config.cache_size_kib
    ))?;
    if config.mmap_size > 0 {
        let _ = connection.pragma_update(None, "mmap_size", config.mmap_size);
    }
    Ok(())
}

/// Ensure the database is in WAL journal mode, retrying transient busy errors
/// and failing closed if WAL is unsupported (e.g. in-memory or read-only).
pub fn enable_wal(connection: &Connection) -> Result<()> {
    enable_wal_with_timeout(connection, BUSY_TIMEOUT)
}

pub(crate) fn enable_wal_with_timeout(connection: &Connection, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match connection.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0)) {
            Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
            Ok(_) => {}
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(error) => return Err(error.into()),
        }
        match connection
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get::<_, String>(0))
        {
            Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
            Ok(mode) => {
                return Err(StoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    format!(
                        "failed to enable SQLite WAL journal mode: active journal_mode is `{mode}`"
                    ),
                )));
            }
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(
                    error.code,
                    ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Read `PRAGMA user_version` as a non-negative `u32`.
///
/// SQLite compiles `PRAGMA user_version` to `OP_ReadCookie`, so caching the
/// prepared statement still reads the live database header on every step.
pub fn user_version(connection: &Connection) -> Result<u32> {
    let mut statement = connection.prepare_cached("PRAGMA user_version")?;
    let value: i64 = statement.query_row([], |row| row.get(0))?;
    u32::try_from(value).map_err(|_| {
        StoreError::CorruptData(format!(
            "invalid negative or oversized user_version {value}"
        ))
    })
}

/// Read `PRAGMA application_id`.
pub fn application_id(connection: &Connection) -> Result<i64> {
    let mut statement = connection.prepare_cached("PRAGMA application_id")?;
    Ok(statement.query_row([], |row| row.get(0))?)
}
