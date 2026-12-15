use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};
use std::time::{Duration, Instant};

use rusqlite::Connection;

use crate::path::{
    DatabaseHeader, canonical_db_key, open_database, open_database_unchecked,
    open_pooled_reader_unchecked, open_readonly_database, prepare_database_path,
    regular_database_file_exists, validate_database_files, validate_path_strict,
};
use crate::pragma::{
    EngineConfig, configure_reader_connection, configure_writer_connection, enable_wal_with_timeout,
};
use crate::writer::{SchemaCheckFn, WriterThread};
use crate::{Result, StoreError};

/// Store-specific schema initialization and validation hooks passed to
/// [`SqliteEngine::open`].
#[derive(Clone, Copy)]
pub struct SchemaSpec {
    /// Stable schema identity tag (for example `"vyane-task"` or `"vyane-dispatch"`).
    /// An open engine for one tag rejects opens requested for another tag.
    pub schema_tag: &'static str,
    /// Diagnostic returned as [`StoreError::CorruptData`] when another store
    /// attempts to open a database already registered under a different tag.
    pub schema_mismatch_message: &'static str,
    /// Run on the connection before `PRAGMA journal_mode = WAL` so a newer or
    /// foreign database is rejected without mutating persistent header bytes.
    pub pre_wal_check: fn(&Connection) -> Result<()>,
    /// Store-specific per-connection settings applied after the engine's own
    /// writer or reader pragmas on every connection the engine opens (the
    /// resident writer, pooled readers, and exclusive maintenance
    /// connections). Use it for limits such as `SQLITE_LIMIT_LENGTH` or
    /// `PRAGMA trusted_schema = OFF`. The engine verifies WAL and sync mode afterwards.
    pub configure_connection: fn(&Connection) -> Result<()>,
    /// Run once on cold engine initialization after WAL, writer pragmas and
    /// [`Self::configure_connection`] are applied. Receives the database path
    /// as passed to [`SqliteEngine::open`] so stores can take companion
    /// locks. Returns `Ok(true)` if the database was created or migrated
    /// (requiring post-migration sidecar validation), or `Ok(false)` if
    /// already at the current schema.
    pub migrate_and_validate: fn(&mut Connection, &Path) -> Result<bool>,
    /// Fast schema version check so an out-of-process schema upgrade fails
    /// closed. The engine runs it before every [`SqliteEngine::read`] and
    /// inside the `BEGIN IMMEDIATE` transaction of every
    /// [`SqliteEngine::write`] batch. [`SqliteEngine::write_inline`] does not
    /// run it: inline operations own their transaction and must check the
    /// schema inside it themselves.
    pub require_current_schema: SchemaCheckFn,
}

struct RegistryEntry {
    init_lock: Weak<Mutex<()>>,
    lifecycle: Weak<RwLock<()>>,
    open_close_lock: Weak<Mutex<()>>,
    engine: Weak<SqliteEngine>,
}

struct RegistryLookup {
    init_lock: Arc<Mutex<()>>,
    lifecycle: Arc<RwLock<()>>,
    open_close_lock: Arc<Mutex<()>>,
    engine: Option<Arc<SqliteEngine>>,
}

static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, RegistryEntry>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<PathBuf, RegistryEntry>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn acquire_mutex<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn acquire_read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn acquire_write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn sweep_registry(map: &mut HashMap<PathBuf, RegistryEntry>) {
    map.retain(|_, entry| {
        entry.engine.strong_count() > 0
            || entry.init_lock.strong_count() > 0
            || entry.lifecycle.strong_count() > 0
            || entry.open_close_lock.strong_count() > 0
    });
}

fn lookup_entry(key: &Path) -> RegistryLookup {
    let mut map = acquire_mutex(registry());
    sweep_registry(&mut map);
    let entry = map
        .entry(key.to_path_buf())
        .or_insert_with(|| RegistryEntry {
            init_lock: Weak::new(),
            lifecycle: Weak::new(),
            open_close_lock: Weak::new(),
            engine: Weak::new(),
        });
    let init_lock = entry.init_lock.upgrade().unwrap_or_else(|| {
        let lock = Arc::new(Mutex::new(()));
        entry.init_lock = Arc::downgrade(&lock);
        lock
    });
    let lifecycle = entry.lifecycle.upgrade().unwrap_or_else(|| {
        let lock = Arc::new(RwLock::new(()));
        entry.lifecycle = Arc::downgrade(&lock);
        lock
    });
    let open_close_lock = entry.open_close_lock.upgrade().unwrap_or_else(|| {
        let lock = Arc::new(Mutex::new(()));
        entry.open_close_lock = Arc::downgrade(&lock);
        lock
    });
    let engine = entry.engine.upgrade();
    RegistryLookup {
        init_lock,
        lifecycle,
        open_close_lock,
        engine,
    }
}

/// Return the shared per-path lifecycle lock for `path` without creating files
/// or parent directories.
pub fn process_lifecycle_lock(path: &Path) -> Result<Arc<RwLock<()>>> {
    let key = canonical_db_key(path)?;
    Ok(lookup_entry(&key).lifecycle)
}

/// Identity of the main database file the resident connections opened.
///
/// On Unix a database replaced at its path (for example by renaming a new
/// file over it) keeps serving the old inode to open descriptors while other
/// processes open the new file. Comparing `(dev, ino)` on every at-rest
/// recheck makes the engine fail closed instead. Windows refuses to delete or
/// replace a file SQLite holds open, so no identity is tracked there.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::symlink_metadata(path)?;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

#[cfg(test)]
thread_local! {
    static BEFORE_COLD_READONLY_LOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_before_cold_readonly_lock_hook() {
    if let Some(hook) = BEFORE_COLD_READONLY_LOCK.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
}

struct SecurityMonitor {
    origin: Instant,
    recheck_interval_ms: u64,
    last_validated_ms: AtomicU64,
    tainted: AtomicBool,
    recheck_lock: Mutex<()>,
}

impl SecurityMonitor {
    fn new(interval: Duration) -> Self {
        let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        Self {
            origin: Instant::now(),
            recheck_interval_ms: interval_ms,
            last_validated_ms: AtomicU64::new(0),
            tainted: AtomicBool::new(false),
            recheck_lock: Mutex::new(()),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn mark_validated(&self) {
        self.last_validated_ms
            .store(self.elapsed_ms(), Ordering::Release);
        self.tainted.store(false, Ordering::Release);
    }

    fn taint(&self) {
        self.tainted.store(true, Ordering::Release);
    }

    fn ensure_fresh(&self, validate: impl FnOnce() -> Result<()>) -> Result<()> {
        if !self.tainted.load(Ordering::Acquire) {
            let now = self.elapsed_ms();
            let last = self.last_validated_ms.load(Ordering::Acquire);
            if now.saturating_sub(last) < self.recheck_interval_ms {
                return Ok(());
            }
        }
        let _guard = acquire_mutex(&self.recheck_lock);
        if !self.tainted.load(Ordering::Acquire) {
            let now = self.elapsed_ms();
            let last = self.last_validated_ms.load(Ordering::Acquire);
            if now.saturating_sub(last) < self.recheck_interval_ms {
                return Ok(());
            }
        }
        match validate() {
            Ok(()) => {
                self.mark_validated();
                Ok(())
            }
            Err(error) => {
                self.taint();
                Err(error)
            }
        }
    }
}

enum WriterSlot {
    /// Initial read-write connection opened on engine startup. Can be borrowed
    /// directly for zero-overhead single-connection reads until the first write
    /// promotes it to a dedicated group-commit writer thread.
    Idle(Option<Connection>),
    /// Temporarily borrowed on a caller thread: by an inline reader before any
    /// write has occurred, or by [`SqliteEngine::write_inline`].
    Borrowed,
    /// Promoted to a dedicated writer thread with `SAVEPOINT` group commit.
    Active(Arc<WriterThread>),
    /// Shut down during [`Drop`].
    Closed,
}

struct ReaderPoolState {
    idle: Vec<Connection>,
    total_opened: usize,
    max_readers: usize,
}

struct ReaderPool {
    state: Mutex<ReaderPoolState>,
    available: Condvar,
}

impl ReaderPool {
    fn new(max_readers: usize) -> Self {
        let max_readers = max_readers.max(1);
        Self {
            state: Mutex::new(ReaderPoolState {
                idle: Vec::with_capacity(max_readers),
                total_opened: 0,
                max_readers,
            }),
            available: Condvar::new(),
        }
    }

    fn try_pop(&self) -> Option<Connection> {
        let mut guard = acquire_mutex(&self.state);
        guard.idle.pop()
    }

    fn has_any_opened(&self) -> bool {
        let guard = acquire_mutex(&self.state);
        guard.total_opened > 0
    }

    fn checkout(&self, open_reader: impl FnOnce() -> Result<Connection>) -> Result<Connection> {
        let mut guard = acquire_mutex(&self.state);
        loop {
            if let Some(conn) = guard.idle.pop() {
                return Ok(conn);
            }
            if guard.total_opened < guard.max_readers {
                guard.total_opened += 1;
                drop(guard);
                match open_reader() {
                    Ok(conn) => return Ok(conn),
                    Err(error) => {
                        let mut guard = acquire_mutex(&self.state);
                        guard.total_opened = guard.total_opened.saturating_sub(1);
                        self.available.notify_one();
                        return Err(error);
                    }
                }
            }
            guard = self
                .available
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn checkin(&self, conn: Connection) {
        let mut guard = acquire_mutex(&self.state);
        guard.idle.push(conn);
        self.available.notify_one();
    }

    fn discard(&self) {
        let mut guard = acquire_mutex(&self.state);
        guard.total_opened = guard.total_opened.saturating_sub(1);
        self.available.notify_one();
    }

    fn close_all(&self) {
        let mut guard = acquire_mutex(&self.state);
        guard.idle.clear();
        guard.total_opened = 0;
    }
}

enum BorrowedConnection<'a> {
    IdleWriter {
        engine: &'a SqliteEngine,
        conn: Option<Connection>,
    },
    PooledReader {
        engine: &'a SqliteEngine,
        conn: Option<Connection>,
    },
}

impl BorrowedConnection<'_> {
    fn conn_mut(&mut self) -> &mut Connection {
        match self {
            Self::IdleWriter { conn, .. } | Self::PooledReader { conn, .. } => conn
                .as_mut()
                .expect("borrowed sqlite connection present until drop"),
        }
    }
}

impl Drop for BorrowedConnection<'_> {
    fn drop(&mut self) {
        let panicking = std::thread::panicking();
        match self {
            Self::IdleWriter { engine, conn } => {
                if panicking {
                    let discarded = conn.take();
                    {
                        let _oc = acquire_mutex(&engine.open_close_lock);
                        drop(discarded);
                    }
                    let mut slot = acquire_mutex(&engine.writer_slot);
                    // Re-open lazily if needed; mark slot closed only on drop.
                    *slot = WriterSlot::Idle(None);
                    engine.writer_cv.notify_all();
                } else {
                    // An operation that returns with a transaction still open
                    // (for example after a failed rollback) must not leave it
                    // on the shared writer: close the connection, which rolls
                    // the transaction back, and reopen lazily on next use.
                    let returned = match conn.take() {
                        Some(connection) if connection.is_autocommit() => Some(connection),
                        Some(connection) => {
                            let _oc = acquire_mutex(&engine.open_close_lock);
                            drop(connection);
                            None
                        }
                        None => None,
                    };
                    let mut slot = acquire_mutex(&engine.writer_slot);
                    *slot = WriterSlot::Idle(returned);
                    engine.writer_cv.notify_all();
                }
            }
            Self::PooledReader { engine, conn } => {
                if panicking {
                    {
                        let _oc = acquire_mutex(&engine.open_close_lock);
                        drop(conn.take());
                    }
                    engine.readers.discard();
                } else if let Some(c) = conn.take() {
                    if c.is_autocommit() {
                        engine.readers.checkin(c);
                    } else {
                        {
                            let _oc = acquire_mutex(&engine.open_close_lock);
                            drop(c);
                        }
                        engine.readers.discard();
                    }
                }
            }
        }
    }
}

/// Exclusive connection guard holding the per-path lifecycle write lock.
///
/// The SQLite connection is closed under the per-path `open_close_lock` before
/// the lifecycle lock is released.
pub struct ExclusiveConnectionGuard<'a> {
    // Field order is load-bearing: `connection` is dropped in `Drop` under
    // `open_close_lock` before `_life` is released.
    connection: Option<Connection>,
    open_close_lock: &'a Mutex<()>,
    _life: RwLockWriteGuard<'a, ()>,
}

impl Deref for ExclusiveConnectionGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection
            .as_ref()
            .expect("exclusive sqlite connection present until drop")
    }
}

impl DerefMut for ExclusiveConnectionGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.connection
            .as_mut()
            .expect("exclusive sqlite connection present until drop")
    }
}

impl Drop for ExclusiveConnectionGuard<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            let _oc = acquire_mutex(self.open_close_lock);
            drop(connection);
        }
    }
}

/// Resident SQLite engine shared across same-process handles via a `Weak`
/// process registry keyed by [`canonical_db_key`].
///
/// Keeps a dedicated read-write connection (FULL sync by default,
/// WAL mode, `prepare_cached`, `mmap_size`) and a bounded pool of read-only
/// WAL connections. Dropping the last `Arc<SqliteEngine>` synchronously closes
/// the writer thread and every SQLite handle before returning.
pub struct SqliteEngine {
    path: PathBuf,
    key: PathBuf,
    schema_tag: &'static str,
    require_current_schema: SchemaCheckFn,
    configure_connection: fn(&Connection) -> Result<()>,
    /// Revalidate and tighten Windows WAL sidecars after each successful
    /// [`SqliteEngine::write_inline`] operation, matching the writer thread's
    /// post-commit check for databases in a non-private parent directory.
    tighten_inline_sidecars: bool,
    config: EngineConfig,
    _init_lock: Arc<Mutex<()>>,
    lifecycle: Arc<RwLock<()>>,
    open_close_lock: Arc<Mutex<()>>,
    writer_slot: Mutex<WriterSlot>,
    writer_cv: Condvar,
    readers: ReaderPool,
    security: SecurityMonitor,
    #[cfg(unix)]
    identity: FileIdentity,
}

impl std::fmt::Debug for SqliteEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SqliteEngine")
            .field("path", &self.path)
            .field("schema_tag", &self.schema_tag)
            .finish_non_exhaustive()
    }
}

impl Drop for SqliteEngine {
    fn drop(&mut self) {
        let _oc = acquire_mutex(&self.open_close_lock);
        let prev = {
            let mut slot = acquire_mutex(&self.writer_slot);
            std::mem::replace(&mut *slot, WriterSlot::Closed)
        };
        drop(prev);
        self.readers.close_all();
    }
}

impl SqliteEngine {
    /// Open or attach to the resident engine for `path`.
    pub fn open(
        path: impl AsRef<Path>,
        spec: SchemaSpec,
        config: EngineConfig,
    ) -> Result<Arc<Self>> {
        Self::open_or_attach(path, spec, config).map(|(engine, _)| engine)
    }

    /// Open or attach to the resident engine for `path`, also reporting
    /// whether this call initialized it.
    ///
    /// The flag is `true` when this call opened the database and ran
    /// [`SchemaSpec::migrate_and_validate`], and `false` when it attached to
    /// an engine that is already resident in this process. Stores that run
    /// per-open checks inside their migration hook use it to repeat those
    /// checks on attach.
    pub fn open_or_attach(
        path: impl AsRef<Path>,
        spec: SchemaSpec,
        config: EngineConfig,
    ) -> Result<(Arc<Self>, bool)> {
        Self::open_impl(path.as_ref(), spec, config, true)
    }

    /// Open for writes without ever creating a missing database or parent.
    pub fn open_existing(path: &Path, spec: SchemaSpec, config: EngineConfig) -> Result<Arc<Self>> {
        Self::open_impl(path, spec, config, false).map(|(engine, _)| engine)
    }

    fn open_impl(
        path: &Path,
        spec: SchemaSpec,
        config: EngineConfig,
        create: bool,
    ) -> Result<(Arc<Self>, bool)> {
        let key = canonical_db_key(path)?;
        let lookup = lookup_entry(&key);

        if let Some(engine) = lookup.engine {
            return attach_existing(engine, path, spec, config, create)
                .map(|engine| (engine, false));
        }

        // Cold open path: serialize initialization for this canonical path only.
        let _init = acquire_mutex(&lookup.init_lock);
        if let Some(engine) = lookup_entry(&key).engine {
            return attach_existing(engine, path, spec, config, create)
                .map(|engine| (engine, false));
        }

        let _life = acquire_write(&lookup.lifecycle);
        let _oc = acquire_mutex(&lookup.open_close_lock);

        if create {
            prepare_database_path(path)?;
        } else {
            validate_path_strict(path)?;
            #[cfg(unix)]
            crate::path::validate_existing_parent(path)?;
        }
        let mut connection = open_database_unchecked(path)?;
        #[cfg(unix)]
        let identity = file_identity(path)?;
        connection.busy_timeout(config.busy_timeout)?;

        // Check version / identity before mutating persistent PRAGMAs.
        (spec.pre_wal_check)(&connection)?;

        enable_wal_with_timeout(&connection, config.busy_timeout)?;
        configure_writer_connection(&connection, &config)?;
        (spec.configure_connection)(&connection)?;
        crate::pragma::verify_writer(&connection, &config)?;

        let mutated = (spec.migrate_and_validate)(&mut connection, path)?;
        // A migration also owns the connection. Verify its final PRAGMAs
        // before publishing a handle another caller could attach to.
        crate::pragma::verify_writer(&connection, &config)?;
        #[cfg(windows)]
        let parent_non_private = crate::path::parent_has_non_private_mode(path);
        #[cfg(not(windows))]
        let parent_non_private = false;
        if mutated || parent_non_private {
            // Newly created or reopened WAL/SHM sidecars in a non-private
            // parent directory must be tightened immediately after SQLite
            // opens or migrates the database.
            validate_database_files(path)?;
        }

        let engine = Arc::new(Self {
            path: path.to_path_buf(),
            key: key.clone(),
            schema_tag: spec.schema_tag,
            require_current_schema: spec.require_current_schema,
            configure_connection: spec.configure_connection,
            tighten_inline_sidecars: parent_non_private,
            config,
            _init_lock: Arc::clone(&lookup.init_lock),
            lifecycle: Arc::clone(&lookup.lifecycle),
            open_close_lock: Arc::clone(&lookup.open_close_lock),
            writer_slot: Mutex::new(WriterSlot::Idle(Some(connection))),
            writer_cv: Condvar::new(),
            readers: ReaderPool::new(config.max_readers),
            security: SecurityMonitor::new(config.security_recheck_interval),
            #[cfg(unix)]
            identity,
        });

        {
            let mut map = acquire_mutex(registry());
            if let Some(entry) = map.get_mut(&key) {
                entry.engine = Arc::downgrade(&engine);
            }
        }

        Ok((engine, true))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn canonical_key(&self) -> &Path {
        &self.key
    }

    #[must_use]
    pub fn schema_tag(&self) -> &'static str {
        self.schema_tag
    }

    /// Per-path lifecycle lock shared across all handles aliasing this database.
    #[must_use]
    pub fn lifecycle_lock(&self) -> &Arc<RwLock<()>> {
        &self.lifecycle
    }

    /// Execute a read operation on a resident WAL connection.
    ///
    /// Runs inline on the caller thread with `prepare_cached` reuse and
    /// concurrent WAL snapshot reads.
    pub fn read<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&mut Connection) -> std::result::Result<T, E>,
    {
        let _life = acquire_read(&self.lifecycle);
        self.security
            .ensure_fresh(|| self.validate_resident_files())
            .map_err(E::from)?;
        self.read_inner(operation)
    }

    fn read_inner<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&mut Connection) -> std::result::Result<T, E>,
    {
        let mut borrowed = self.checkout_reader().map_err(E::from)?;
        let conn = borrowed.conn_mut();
        (self.require_current_schema)(conn).map_err(E::from)?;
        operation(conn)
    }

    /// Execute an atomic write operation inside a `BEGIN IMMEDIATE` transaction
    /// on the dedicated writer thread with the selected WAL durability and
    /// automatic `SAVEPOINT` group commit under concurrency.
    pub fn write<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&Connection) -> std::result::Result<T, E> + Send + 'static,
    {
        let _life = acquire_read(&self.lifecycle);
        self.security
            .ensure_fresh(|| self.validate_resident_files())
            .map_err(E::from)?;
        let writer = self.ensure_writer_thread().map_err(E::from)?;
        writer.execute(operation)
    }

    /// Execute an explicit batch of write steps in a single `BEGIN IMMEDIATE`
    /// transaction with the selected WAL durability.
    pub fn write_batch<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&Connection) -> std::result::Result<T, E> + Send + 'static,
    {
        self.write(operation)
    }

    /// Read from an existing database without creating the file or any parent
    /// directory.
    ///
    /// Returns `Ok(None)` when the file does not exist. Reuses an already-open
    /// resident engine if present (after strict at-rest permission validation
    /// and schema-tag check), or opens a locked, read-only connection that
    /// pre-validates the 100-byte SQLite header before SQLite touches the path.
    pub fn read_readonly_without_create<T, E>(
        path: &Path,
        expected_schema_tag: &'static str,
        schema_mismatch_message: &'static str,
        header_precheck: impl FnOnce(&DatabaseHeader) -> Result<()>,
        require_current_schema: SchemaCheckFn,
        read_fn: impl FnOnce(&Connection) -> std::result::Result<T, E>,
    ) -> std::result::Result<Option<T>, E>
    where
        E: From<StoreError>,
    {
        if !regular_database_file_exists(path).map_err(E::from)? {
            return Ok(None);
        }
        let key = canonical_db_key(path).map_err(E::from)?;
        let lookup = lookup_entry(&key);

        if let Some(engine) = lookup.engine {
            return Self::read_existing_engine(
                &engine,
                path,
                expected_schema_tag,
                schema_mismatch_message,
                read_fn,
            );
        }

        #[cfg(test)]
        run_before_cold_readonly_lock_hook();
        let life = acquire_write(&lookup.lifecycle);
        // A concurrent cold open may have published a resident engine between
        // the lookup above and this lock. Never open a raw descriptor beside
        // it: on Unix, closing any descriptor for the inode releases every
        // POSIX lock this process holds on it, including the resident
        // connections' WAL locks.
        if let Some(engine) = lookup_entry(&key).engine {
            drop(life);
            return Self::read_existing_engine(
                &engine,
                path,
                expected_schema_tag,
                schema_mismatch_message,
                read_fn,
            );
        }
        let _life = life;
        let _oc = acquire_mutex(&lookup.open_close_lock);
        if !regular_database_file_exists(path).map_err(E::from)? {
            return Ok(None);
        }
        let connection = open_readonly_database(path, header_precheck).map_err(E::from)?;
        connection
            .busy_timeout(crate::pragma::BUSY_TIMEOUT)
            .map_err(|e| E::from(StoreError::from(e)))?;
        connection
            .pragma_update(None, "query_only", true)
            .map_err(|e| E::from(StoreError::from(e)))?;
        let result = require_current_schema(&connection)
            .map_err(E::from)
            .and_then(|()| read_fn(&connection));
        // Even a failed read can recreate WAL sidecars with inherited ACLs.
        // Tighten them while the database is pinned and both locks are held.
        #[cfg(windows)]
        if crate::path::parent_has_non_private_mode(path) {
            crate::path::validate_after_commit(path).map_err(E::from)?;
        }
        drop(connection);
        result.map(Some)
    }

    fn read_existing_engine<T, E>(
        engine: &Arc<Self>,
        path: &Path,
        expected_schema_tag: &'static str,
        schema_mismatch_message: &'static str,
        read_fn: impl FnOnce(&Connection) -> std::result::Result<T, E>,
    ) -> std::result::Result<Option<T>, E>
    where
        E: From<StoreError>,
    {
        let _life = acquire_read(&engine.lifecycle);
        if !regular_database_file_exists(path).map_err(E::from)? {
            return Ok(None);
        }
        if let Err(error) = engine.validate_files_at(path) {
            engine.security.taint();
            return Err(E::from(error));
        }
        engine.security.mark_validated();
        if engine.schema_tag != expected_schema_tag {
            return Err(E::from(StoreError::CorruptData(
                schema_mismatch_message.into(),
            )));
        }
        engine.read_inner(|conn| read_fn(conn)).map(Some)
    }

    /// Open a dedicated exclusive connection holding the per-path lifecycle
    /// write lock. Intended for contract/serialization tests and explicit
    /// maintenance checks.
    pub fn exclusive_connection(&self) -> Result<ExclusiveConnectionGuard<'_>> {
        let life = acquire_write(&self.lifecycle);
        let _oc = acquire_mutex(&self.open_close_lock);
        let connection = open_database(&self.path)?;
        connection.busy_timeout(self.config.busy_timeout)?;
        (self.require_current_schema)(&connection)?;
        configure_writer_connection(&connection, &self.config)?;
        (self.configure_connection)(&connection)?;
        crate::pragma::verify_writer(&connection, &self.config)?;
        validate_database_files(&self.path)?;
        Ok(ExclusiveConnectionGuard {
            connection: Some(connection),
            open_close_lock: &self.open_close_lock,
            _life: life,
        })
    }

    /// Strict at-rest validation of `path` plus, on Unix, a check that it still
    /// names the file the resident connections opened.
    fn validate_files_at(&self, path: &Path) -> Result<()> {
        validate_path_strict(path)?;
        #[cfg(unix)]
        if file_identity(path)? != self.identity {
            return Err(StoreError::InvalidInput(
                "database file was replaced while the store was open; close every handle and reopen it"
                    .into(),
            ));
        }
        Ok(())
    }

    fn validate_resident_files(&self) -> Result<()> {
        self.validate_files_at(&self.path)
    }

    fn checkout_reader(&self) -> Result<BorrowedConnection<'_>> {
        if let Some(conn) = self.readers.try_pop() {
            return Ok(BorrowedConnection::PooledReader {
                engine: self,
                conn: Some(conn),
            });
        }

        // Fast path for cold open + read and read-only workloads: borrow the
        // initial connection directly without opening a second handle or
        // spawning the writer thread.
        if !self.readers.has_any_opened()
            && let Ok(mut slot) = self.writer_slot.try_lock()
            && let WriterSlot::Idle(ref mut maybe_conn) = *slot
            && let Some(conn) = maybe_conn.take()
        {
            *slot = WriterSlot::Borrowed;
            return Ok(BorrowedConnection::IdleWriter {
                engine: self,
                conn: Some(conn),
            });
        }

        let conn = self.readers.checkout(|| {
            let _oc = acquire_mutex(&self.open_close_lock);
            let conn = open_pooled_reader_unchecked(&self.path)?;
            configure_reader_connection(&conn, &self.config)?;
            (self.configure_connection)(&conn)?;
            Ok(conn)
        })?;
        Ok(BorrowedConnection::PooledReader {
            engine: self,
            conn: Some(conn),
        })
    }

    /// Reopen the resident read-write connection after a panic discarded it.
    fn reopen_writer_connection(&self) -> Result<Connection> {
        let _oc = acquire_mutex(&self.open_close_lock);
        let conn = open_database_unchecked(&self.path)?;
        configure_writer_connection(&conn, &self.config)?;
        (self.configure_connection)(&conn)?;
        crate::pragma::verify_writer(&conn, &self.config)?;
        Ok(conn)
    }

    /// Execute `operation` with exclusive use of the resident read-write
    /// connection on the caller thread.
    ///
    /// The connection is the same one [`Self::open`] configured with
    /// the selected WAL durability and the store's
    /// [`SchemaSpec::configure_connection`]; it stays open across calls, so
    /// `prepare_cached` statements are reused. Unlike [`Self::write`], the
    /// operation may borrow from the caller and owns its own transaction:
    /// it must begin (`BEGIN IMMEDIATE`), validate its schema and commit
    /// itself. Writes are serialized per engine but are not group-committed;
    /// each operation commits under the configured sync policy.
    ///
    /// On Windows, when the database lives in a non-private parent directory,
    /// the WAL sidecars are revalidated and tightened after every successful
    /// operation, as the writer thread does after each commit.
    ///
    /// An engine whose dedicated writer thread already started (because
    /// [`Self::write`] ran) rejects inline writes instead of opening a
    /// second writer connection. Concurrent [`Self::read`] calls use pooled
    /// WAL readers while an inline write holds the connection.
    pub fn write_inline<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&mut Connection) -> std::result::Result<T, E>,
    {
        let _life = acquire_read(&self.lifecycle);
        self.security
            .ensure_fresh(|| self.validate_resident_files())
            .map_err(E::from)?;
        let mut borrowed = self.checkout_inline_writer().map_err(E::from)?;
        let value = operation(borrowed.conn_mut())?;
        if self.tighten_inline_sidecars {
            // Newly created or recreated sidecars in a non-private parent
            // directory are tightened after the operation's commit, exactly
            // as the writer thread does after each batch commit.
            validate_database_files(&self.path).map_err(E::from)?;
        }
        Ok(value)
    }

    fn checkout_inline_writer(&self) -> Result<BorrowedConnection<'_>> {
        let mut slot = acquire_mutex(&self.writer_slot);
        loop {
            match &mut *slot {
                WriterSlot::Idle(maybe_conn) => {
                    let conn = match maybe_conn.take() {
                        Some(conn) => conn,
                        None => self.reopen_writer_connection()?,
                    };
                    *slot = WriterSlot::Borrowed;
                    return Ok(BorrowedConnection::IdleWriter {
                        engine: self,
                        conn: Some(conn),
                    });
                }
                WriterSlot::Borrowed => {
                    slot = self
                        .writer_cv
                        .wait(slot)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                WriterSlot::Active(_) => {
                    return Err(StoreError::InvalidInput(
                        "inline sqlite writes are unavailable after the writer thread started"
                            .into(),
                    ));
                }
                WriterSlot::Closed => {
                    return Err(StoreError::Io(std::io::Error::other(
                        "sqlite engine is closed",
                    )));
                }
            }
        }
    }

    fn ensure_writer_thread(&self) -> Result<Arc<WriterThread>> {
        let mut slot = acquire_mutex(&self.writer_slot);
        loop {
            match &mut *slot {
                WriterSlot::Active(writer) => return Ok(Arc::clone(writer)),
                WriterSlot::Borrowed => {
                    slot = self
                        .writer_cv
                        .wait(slot)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                WriterSlot::Idle(maybe_conn) => {
                    let conn = match maybe_conn.take() {
                        Some(conn) => conn,
                        None => self.reopen_writer_connection()?,
                    };
                    #[cfg(windows)]
                    let tighten_sidecars = crate::path::parent_has_non_private_mode(&self.path);
                    #[cfg(not(windows))]
                    let tighten_sidecars = false;
                    let writer = Arc::new(WriterThread::spawn(
                        conn,
                        self.path.clone(),
                        self.require_current_schema,
                        self.config,
                        tighten_sidecars,
                    )?);
                    *slot = WriterSlot::Active(Arc::clone(&writer));
                    return Ok(writer);
                }
                WriterSlot::Closed => {
                    return Err(StoreError::Io(std::io::Error::other(
                        "sqlite engine is closed",
                    )));
                }
            }
        }
    }
}

fn attach_existing(
    engine: Arc<SqliteEngine>,
    path: &Path,
    spec: SchemaSpec,
    config: EngineConfig,
    create: bool,
) -> Result<Arc<SqliteEngine>> {
    #[cfg(not(unix))]
    let _ = create;
    {
        let _life = acquire_read(&engine.lifecycle);
        #[cfg(unix)]
        {
            let parent = if create {
                crate::path::ensure_open_parent_directory(path)
            } else {
                crate::path::validate_existing_parent(path)
            };
            if let Err(error) = parent {
                // A missing alias component need not invalidate a healthy resident path.
                let missing_alias = !create
                    && matches!(&error, StoreError::Io(e) if e.kind() == std::io::ErrorKind::NotFound)
                    && crate::path::validate_existing_parent(&engine.path).is_ok()
                    && engine.validate_resident_files().is_ok();
                if !missing_alias {
                    engine.security.taint();
                }
                return Err(error);
            }
        }
        if let Err(error) = engine.validate_files_at(path) {
            engine.security.taint();
            return Err(error);
        }
        engine.security.mark_validated();
        if engine.config.durability != config.durability {
            return Err(StoreError::InvalidInput(
                "conflicting resident WAL durability".into(),
            ));
        }
        if engine.schema_tag != spec.schema_tag {
            return Err(StoreError::CorruptData(spec.schema_mismatch_message.into()));
        }
    }
    Ok(engine)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn normal_is_explicit_wal_only_and_cannot_weaken_an_attach() {
        let dir = private_tempdir();
        let path = dir.path().join("normal.sqlite");
        let normal = EngineConfig {
            durability: crate::Durability::Normal,
            ..EngineConfig::default()
        };
        assert!(
            configure_writer_connection(&Connection::open_in_memory().unwrap(), &normal).is_err()
        );
        let engine = SqliteEngine::open(&path, test_spec(), normal).unwrap();
        let (sync, journal): (i64, String) = engine
            .write::<_, StoreError, _>(|db| {
                Ok((
                    db.pragma_query_value(None, "synchronous", |r| r.get(0))?,
                    db.pragma_query_value(None, "journal_mode", |r| r.get(0))?,
                ))
            })
            .unwrap();
        assert_eq!((sync, journal), (1, "wal".into()));
        assert!(SqliteEngine::open(&path, test_spec(), EngineConfig::default()).is_err());
        drop(engine);
        let mut spec = test_spec();
        spec.configure_connection = |db| Ok(db.pragma_update(None, "synchronous", "OFF")?);
        assert!(SqliteEngine::open(&path, spec, normal).is_err());
        let mut spec = test_spec();
        spec.migrate_and_validate = |db, _| {
            db.pragma_update(None, "synchronous", "OFF")?;
            Ok(false)
        };
        assert!(SqliteEngine::open(&path, spec, normal).is_err());
    }

    #[test]
    fn write_path_idle_checkpoint_waits_for_a_pinned_reader() {
        let dir = private_tempdir();
        let path = dir.path().join("idle.sqlite");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN; SELECT * FROM kv;").unwrap();
        engine
            .write::<_, StoreError, _>(|db| {
                db.execute("INSERT INTO kv VALUES('k', zeroblob(1048576))", [])?;
                Ok(())
            })
            .unwrap();
        let wal = crate::sqlite_sidecar(&path, "-wal");
        std::thread::sleep(std::time::Duration::from_millis(650));
        assert!(wal.metadata().unwrap().len() > 0);
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM kv", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        reader.execute_batch("COMMIT").unwrap();
        for _ in 0..60 {
            if wal.metadata().unwrap().len() == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(wal.metadata().unwrap().len(), 0);
        assert_eq!(
            reader
                .query_row("SELECT count(*) FROM kv", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    use std::sync::{Arc, Barrier};

    use super::*;

    use crate::test_support::private_tempdir;

    fn test_spec() -> SchemaSpec {
        SchemaSpec {
            schema_tag: "test-kv",
            schema_mismatch_message: "database is not a test-kv database",
            pre_wal_check: |conn| {
                let version = crate::pragma::user_version(conn)?;
                if version > 1 {
                    return Err(StoreError::UnsupportedSchema {
                        found: version,
                        supported: 1,
                    });
                }
                Ok(())
            },
            configure_connection: |conn| {
                conn.pragma_update(None, "trusted_schema", false)?;
                Ok(())
            },
            migrate_and_validate: |conn, _path| {
                let version = crate::pragma::user_version(conn)?;
                if version == 0 {
                    let tx =
                        conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    if crate::pragma::user_version(&tx)? == 0 {
                        tx.execute_batch(
                            "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                             PRAGMA user_version = 1;",
                        )?;
                        tx.commit()?;
                        return Ok(true);
                    }
                }
                Ok(false)
            },
            require_current_schema: |conn| {
                let version = crate::pragma::user_version(conn)?;
                if version > 1 {
                    return Err(StoreError::UnsupportedSchema {
                        found: version,
                        supported: 1,
                    });
                }
                if version != 1 {
                    return Err(StoreError::CorruptData(format!(
                        "unexpected schema version {version}"
                    )));
                }
                Ok(())
            },
        }
    }

    #[test]
    fn writer_keeps_synchronous_full_and_wal_mode() {
        let dir = private_tempdir();
        let path = dir.path().join("durability.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        let (sync_mode, journal_mode, fk_mode): (i64, String, i64) = engine
            .write::<_, StoreError, _>(|conn| {
                let sync: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
                let journal: String =
                    conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
                let fk: i64 = conn.pragma_query_value(None, "foreign_keys", |row| row.get(0))?;
                Ok((sync, journal, fk))
            })
            .unwrap();

        // SQLite PRAGMA synchronous: 0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA.
        assert_eq!(sync_mode, 2, "writer MUST enforce PRAGMA synchronous=FULL");
        assert!(journal_mode.eq_ignore_ascii_case("wal"));
        assert_eq!(fk_mode, 1, "writer MUST enforce PRAGMA foreign_keys=ON");
    }

    #[test]
    fn write_inline_uses_resident_durable_connection_with_store_configuration() {
        let dir = private_tempdir();
        let path = dir.path().join("inline.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        let borrowed_key = String::from("borrowed");
        let (sync_mode, trusted_schema): (i64, i64) = engine
            .write_inline::<_, StoreError, _>(|conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                tx.execute(
                    "INSERT INTO kv (k, v) VALUES (?1, 'inline')",
                    [borrowed_key.as_str()],
                )?;
                let sync: i64 = tx.pragma_query_value(None, "synchronous", |row| row.get(0))?;
                let trusted: i64 =
                    tx.pragma_query_value(None, "trusted_schema", |row| row.get(0))?;
                tx.commit()?;
                Ok((sync, trusted))
            })
            .unwrap();
        assert_eq!(
            sync_mode, 2,
            "inline writer MUST keep PRAGMA synchronous=FULL"
        );
        assert_eq!(trusted_schema, 0, "store connection hook must apply");

        // Hold the writer while a second thread reads: the reader must use a
        // pooled WAL connection that also carries the store configuration.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder_engine = Arc::clone(&engine);
        let holder = std::thread::spawn(move || {
            holder_engine
                .write_inline::<_, StoreError, _>(|_conn| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
                .unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (value, reader_trusted): (String, i64) = engine
            .read::<_, StoreError, _>(|conn| {
                let value = conn.query_row("SELECT v FROM kv WHERE k = 'borrowed'", [], |row| {
                    row.get(0)
                })?;
                let trusted = conn.pragma_query_value(None, "trusted_schema", |row| row.get(0))?;
                Ok((value, trusted))
            })
            .unwrap();
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(value, "inline");
        assert_eq!(
            reader_trusted, 0,
            "pooled readers must apply the store hook"
        );
    }

    #[test]
    fn write_inline_rolls_back_dropped_transaction_and_recovers_after_panic() {
        let dir = private_tempdir();
        let path = dir.path().join("inline-panic.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        let error = engine
            .write_inline::<(), StoreError, _>(|conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                tx.execute("INSERT INTO kv (k, v) VALUES ('aborted', 'x')", [])?;
                Err(StoreError::InvalidInput("abort".into()))
            })
            .unwrap_err();
        assert!(matches!(error, StoreError::InvalidInput(_)));

        let panic_engine = Arc::clone(&engine);
        let panicked = std::thread::spawn(move || {
            let _ = panic_engine.write_inline::<(), StoreError, _>(|conn| {
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .unwrap();
                tx.execute("INSERT INTO kv (k, v) VALUES ('panicked', 'x')", [])
                    .unwrap();
                panic!("intentional inline writer panic");
            });
        })
        .join();
        assert!(panicked.is_err());

        engine
            .write_inline::<_, StoreError, _>(|conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                tx.execute("INSERT INTO kv (k, v) VALUES ('after', 'ok')", [])?;
                tx.commit()?;
                Ok(())
            })
            .unwrap();
        let keys: Vec<String> = engine
            .read::<_, StoreError, _>(|conn| {
                let mut stmt = conn.prepare_cached("SELECT k FROM kv ORDER BY k")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap();
        assert_eq!(keys, vec!["after"]);
    }

    #[test]
    fn write_inline_rejects_engine_with_active_writer_thread() {
        let dir = private_tempdir();
        let path = dir.path().join("inline-active.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
        engine
            .write::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('threaded', '1')", [])?;
                Ok(())
            })
            .unwrap();
        let error = engine
            .write_inline::<(), StoreError, _>(|_conn| Ok(()))
            .unwrap_err();
        assert!(matches!(error, StoreError::InvalidInput(_)));
    }

    #[test]
    fn readonly_read_uses_engine_published_before_its_lifecycle_lock() {
        let dir = private_tempdir();
        let path = dir.path().join("readonly-race.sqlite3");
        drop(SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap());

        // Publish a resident engine after the read-only path looked the path
        // up (and found none) but before it takes the lifecycle lock.
        let published = std::rc::Rc::new(std::cell::RefCell::new(None));
        let hook_published = std::rc::Rc::clone(&published);
        let hook_path = path.clone();
        BEFORE_COLD_READONLY_LOCK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                let engine =
                    SqliteEngine::open(&hook_path, test_spec(), EngineConfig::default()).unwrap();
                *hook_published.borrow_mut() = Some(engine);
            }));
        });

        let cache_size = SqliteEngine::read_readonly_without_create::<i64, StoreError>(
            &path,
            "test-kv",
            "database is not a test-kv database",
            |_| Ok(()),
            test_spec().require_current_schema,
            |conn| Ok(conn.pragma_query_value(None, "cache_size", |row| row.get(0))?),
        )
        .unwrap()
        .expect("database exists");

        assert!(
            published.borrow().is_some(),
            "test hook must have published a resident engine"
        );
        // Engine connections carry the engine's page cache setting; a raw
        // read-only connection opened beside the engine would not.
        assert_eq!(
            cache_size,
            crate::pragma::DEFAULT_CACHE_SIZE_KIB,
            "read-only read must use the resident engine instead of a raw connection"
        );
    }

    #[test]
    fn write_inline_discards_connection_left_inside_a_transaction() {
        let dir = private_tempdir();
        let path = dir.path().join("inline-open-transaction.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        // Leave a transaction open, as a failed rollback would.
        engine
            .write_inline::<_, StoreError, _>(|conn| {
                conn.execute_batch(
                    "BEGIN IMMEDIATE; INSERT INTO kv (k, v) VALUES ('leaked', 'x');",
                )?;
                Ok(())
            })
            .unwrap();

        engine
            .write_inline::<_, StoreError, _>(|conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                tx.execute("INSERT INTO kv (k, v) VALUES ('next', 'ok')", [])?;
                tx.commit()?;
                Ok(())
            })
            .expect("a later inline write must start on a clean connection");
        let keys: Vec<String> = engine
            .read::<_, StoreError, _>(|conn| {
                let mut stmt = conn.prepare_cached("SELECT k FROM kv ORDER BY k")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap();
        assert_eq!(
            keys,
            vec!["next"],
            "the abandoned transaction must roll back"
        );
    }

    #[cfg(unix)]
    #[test]
    fn replaced_database_file_fails_closed_on_next_recheck() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_tempdir();
        let path = dir.path().join("replaced.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
        engine
            .write_inline::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('old', '1')", [])?;
                Ok(())
            })
            .unwrap();

        let replacement = dir.path().join("replacement.sqlite3");
        {
            let other = Connection::open(&replacement).unwrap();
            other
                .execute_batch(
                    "CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL); PRAGMA user_version = 1;",
                )
                .unwrap();
        }
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        std::thread::sleep(
            crate::pragma::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(20),
        );
        let error = engine
            .read::<i64, StoreError, _>(|conn| {
                Ok(conn.query_row("SELECT COUNT(*) FROM kv", [], |row| row.get(0))?)
            })
            .expect_err("a replaced database file must fail closed");
        assert!(matches!(error, StoreError::InvalidInput(_)), "{error:?}");
        assert!(matches!(
            SqliteEngine::open(&path, test_spec(), EngineConfig::default()),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resident_alias_only_creates_missing_parents_for_open() {
        let dir = private_tempdir();
        let direct = dir.path().join("shared.sqlite3");
        let nested = dir.path().join("nested");
        let alias = nested.join("..").join("shared.sqlite3");
        let resident = SqliteEngine::open(&direct, test_spec(), EngineConfig::default()).unwrap();

        assert!(matches!(
            SqliteEngine::open_existing(&alias, test_spec(), EngineConfig::default()),
            Err(StoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(!nested.try_exists().unwrap());
        assert!(!resident.security.tainted.load(Ordering::Acquire));

        let attached = SqliteEngine::open(&alias, test_spec(), EngineConfig::default()).unwrap();
        assert!(nested.is_dir());
        assert!(Arc::ptr_eq(&resident, &attached));

        let link = dir.path().join("dangling");
        std::os::unix::fs::symlink("missing", &link).unwrap();
        let linked = link.join("..").join("shared.sqlite3");
        assert!(matches!(
            SqliteEngine::open_existing(&linked, test_spec(), EngineConfig::default()),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(resident.security.tainted.load(Ordering::Acquire));
    }

    #[test]
    fn weak_registry_shares_engine_for_aliases_and_reclaims_on_drop() {
        let dir = private_tempdir();
        let direct = dir.path().join("shared.sqlite3");
        let dotted = dir.path().join(".").join("shared.sqlite3");
        let via_parent = dir.path().join("nested").join("..").join("shared.sqlite3");
        let other = dir.path().join("other.sqlite3");

        let a = SqliteEngine::open(&direct, test_spec(), EngineConfig::default()).unwrap();
        let b = SqliteEngine::open(&dotted, test_spec(), EngineConfig::default()).unwrap();
        let c = SqliteEngine::open(&via_parent, test_spec(), EngineConfig::default()).unwrap();
        let d = SqliteEngine::open(&other, test_spec(), EngineConfig::default()).unwrap();

        assert!(Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &c));
        assert!(!Arc::ptr_eq(&a, &d));

        let weak = Arc::downgrade(&a);
        drop((a, b, c));
        assert!(
            weak.upgrade().is_none(),
            "weak registry must reclaim dropped engine immediately"
        );
    }

    #[test]
    fn concurrent_group_commit_isolates_failing_savepoints_without_losing_valid_writes() {
        let dir = private_tempdir();
        let path = dir.path().join("group-commit.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        engine
            .write::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('existing', 'orig')", [])?;
                Ok(())
            })
            .unwrap();

        let workers = 8usize;
        let barrier = Arc::new(Barrier::new(workers));
        let handles = (0..workers)
            .map(|idx| {
                let engine = Arc::clone(&engine);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    if idx % 2 == 0 {
                        // Valid unique insert
                        let key = format!("ok-{idx}");
                        engine
                            .write::<_, StoreError, _>(move |conn| {
                                conn.execute("INSERT INTO kv (k, v) VALUES (?1, 'val')", [key])?;
                                Ok(())
                            })
                            .expect("valid write must succeed despite sibling rollback");
                    } else {
                        // Partial write followed by error: savepoint must roll back the temp row.
                        let bad_key = format!("rolled-back-{idx}");
                        let err = engine
                            .write::<(), StoreError, _>(move |conn| {
                                conn.execute(
                                    "INSERT INTO kv (k, v) VALUES (?1, 'temp')",
                                    [bad_key],
                                )?;
                                Err(StoreError::InvalidInput("intentional abort".into()))
                            })
                            .expect_err("failing op must return error");
                        assert!(matches!(err, StoreError::InvalidInput(_)));
                    }
                })
            })
            .collect::<Vec<_>>();

        for handle in handles {
            handle.join().unwrap();
        }

        let keys: Vec<String> = engine
            .read::<_, StoreError, _>(|conn| {
                let mut stmt = conn.prepare_cached("SELECT k FROM kv ORDER BY k ASC")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .unwrap();

        assert_eq!(keys, vec!["existing", "ok-0", "ok-2", "ok-4", "ok-6"]);
    }

    #[test]
    fn group_commit_aborted_sibling_waits_for_commit_before_returning_error() {
        let dir = private_tempdir();
        let path = dir.path().join("group-commit-linearizable.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        // Warm the writer thread first so subsequent jobs enqueue directly onto
        // the active writer channel in FIFO order.
        engine
            .write::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('seed', '0')", [])?;
                Ok(())
            })
            .unwrap();

        let (blocker_entered_tx, blocker_entered_rx) = std::sync::mpsc::channel();
        let (release_blocker_tx, release_blocker_rx) = std::sync::mpsc::channel();

        let blocker_engine = Arc::clone(&engine);
        let blocker = std::thread::spawn(move || {
            blocker_engine
                .write::<_, StoreError, _>(move |_conn| {
                    blocker_entered_tx.send(()).unwrap();
                    release_blocker_rx
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                    Ok(())
                })
                .unwrap();
        });
        blocker_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        // Enqueue two competing creators for the same key while the writer
        // thread is held in `blocker`, then enqueue a tail job that delays
        // `transaction.commit()` so any early error reply would race ahead of
        // WAL visibility on pooled readers.
        let mut racers = Vec::new();
        for idx in 0..2 {
            let engine = Arc::clone(&engine);
            racers.push(std::thread::spawn(move || {
                let outcome = engine.write::<String, StoreError, _>(move |conn| {
                    let exists: i64 =
                        conn.query_row("SELECT COUNT(*) FROM kv WHERE k = 'raced'", [], |row| {
                            row.get(0)
                        })?;
                    if exists > 0 {
                        return Err(StoreError::InvalidInput("already exists".into()));
                    }
                    let val = format!("winner-{idx}");
                    conn.execute("INSERT INTO kv (k, v) VALUES ('raced', ?1)", [&val])?;
                    Ok(val)
                });
                match outcome {
                    Ok(val) => (true, val),
                    Err(StoreError::InvalidInput(_)) => {
                        let visible: Option<String> = engine
                            .read::<_, StoreError, _>(|conn| {
                                let mut stmt =
                                    conn.prepare_cached("SELECT v FROM kv WHERE k = 'raced'")?;
                                let mut rows = stmt.query([])?;
                                if let Some(row) = rows.next()? {
                                    Ok(Some(row.get(0)?))
                                } else {
                                    Ok(None)
                                }
                            })
                            .unwrap();
                        (
                            false,
                            visible.expect(
                                "aborted sibling must not return before winning sibling commits",
                            ),
                        )
                    }
                    Err(other) => panic!("unexpected error: {other}"),
                }
            }));
        }
        std::thread::sleep(Duration::from_millis(25));

        let tail_engine = Arc::clone(&engine);
        let tail = std::thread::spawn(move || {
            tail_engine
                .write::<_, StoreError, _>(|conn| {
                    std::thread::sleep(Duration::from_millis(60));
                    conn.execute("INSERT INTO kv (k, v) VALUES ('tail', 'done')", [])?;
                    Ok(())
                })
                .unwrap();
        });
        std::thread::sleep(Duration::from_millis(25));

        release_blocker_tx.send(()).unwrap();
        blocker.join().unwrap();
        let results: Vec<(bool, String)> = racers.into_iter().map(|h| h.join().unwrap()).collect();
        tail.join().unwrap();

        assert_eq!(results.iter().filter(|(won, _)| *won).count(), 1);
        assert_eq!(results.iter().filter(|(won, _)| !*won).count(), 1);
        assert_eq!(results[0].1, results[1].1);
    }

    #[test]
    fn exclusive_connection_guard_drops_under_open_close_lock() {
        let dir = private_tempdir();
        let path = dir.path().join("exclusive-drop.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        let guard = engine.exclusive_connection().unwrap();
        let locked = Arc::new(Barrier::new(2));
        let released = Arc::new(AtomicBool::new(false));
        let lock = Arc::clone(&engine.open_close_lock);
        let locked_bg = Arc::clone(&locked);
        let released_bg = Arc::clone(&released);

        let holder = std::thread::spawn(move || {
            let _oc = acquire_mutex(&lock);
            locked_bg.wait();
            std::thread::sleep(Duration::from_millis(40));
            released_bg.store(true, Ordering::Release);
        });

        locked.wait();
        drop(guard);
        assert!(
            released.load(Ordering::Acquire),
            "ExclusiveConnectionGuard::drop must acquire open_close_lock before closing"
        );
        holder.join().unwrap();
    }

    #[test]
    fn idle_writer_panic_closes_under_open_close_lock_and_recovers() {
        let dir = private_tempdir();
        let path = dir.path().join("idle-writer-panic.sqlite3");
        let engine = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();

        let locked = Arc::new(Barrier::new(2));
        let released = Arc::new(AtomicBool::new(false));
        let lock = Arc::clone(&engine.open_close_lock);
        let locked_bg = Arc::clone(&locked);
        let released_bg = Arc::clone(&released);

        let holder = std::thread::spawn(move || {
            let _oc = acquire_mutex(&lock);
            locked_bg.wait();
            std::thread::sleep(Duration::from_millis(40));
            released_bg.store(true, Ordering::Release);
        });

        let panic_engine = Arc::clone(&engine);
        let panic_result = std::thread::spawn(move || {
            let _ = panic_engine.read::<(), StoreError, _>(|_conn| {
                locked.wait();
                panic!("intentional reader panic on borrowed idle writer");
            });
        })
        .join();
        assert!(panic_result.is_err(), "reader thread must panic");
        assert!(
            released.load(Ordering::Acquire),
            "BorrowedConnection::IdleWriter panic drop must acquire open_close_lock"
        );
        holder.join().unwrap();

        // Engine must recover cleanly and serve subsequent writes and reads.
        engine
            .write::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('after-panic', 'ok')", [])?;
                Ok(())
            })
            .unwrap();
        let value: String = engine
            .read::<_, StoreError, _>(|conn| {
                Ok(
                    conn.query_row("SELECT v FROM kv WHERE k = 'after-panic'", [], |row| {
                        row.get(0)
                    })?,
                )
            })
            .unwrap();
        assert_eq!(value, "ok");
    }

    #[cfg(windows)]
    fn non_private_tempdir() -> tempfile::TempDir {
        use std::process::Command;
        use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};

        let dir = tempfile::tempdir().unwrap();
        let output = Command::new("icacls")
            .arg(dir.path())
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)R")
            .output()
            .expect("run icacls");
        assert!(output.status.success());
        assert_eq!(
            private_problem(SecureTarget::Path(dir.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        dir
    }

    #[cfg(windows)]
    fn cold_readonly_round_trip(
        check: SchemaCheckFn,
        read: fn(&Connection) -> Result<i64>,
    ) -> Result<i64> {
        use vyane_core::securefile::{SecureTarget, private_problem};

        let dir = non_private_tempdir();
        let path = dir.path().join("cold.sqlite");
        let spec = test_spec();
        SqliteEngine::open(&path, spec, EngineConfig::default())
            .unwrap()
            .write::<_, StoreError, _>(|db| {
                db.execute("INSERT INTO kv VALUES ('init', '1')", [])?;
                Ok(())
            })
            .unwrap();
        let sidecars = ["-wal", "-shm"].map(|suffix| crate::path::sqlite_sidecar(&path, suffix));
        assert!(sidecars.iter().all(|file| !file.exists()));

        let cold_read = |check, read: fn(&Connection) -> Result<i64>| {
            SqliteEngine::read_readonly_without_create(
                &path,
                spec.schema_tag,
                spec.schema_mismatch_message,
                |_| Ok(()),
                check,
                read,
            )
        };
        let first = cold_read(check, read);
        for file in &sidecars {
            assert_eq!(
                private_problem(SecureTarget::Path(file), None, false).unwrap(),
                None,
                "cold read left a non-private sidecar: {file:?}"
            );
        }
        assert_eq!(
            cold_read(spec.require_current_schema, |db| {
                Ok(db.query_row("SELECT count(*) FROM kv", [], |row| row.get(0))?)
            })
            .unwrap(),
            Some(1)
        );
        SqliteEngine::open(&path, spec, EngineConfig::default()).unwrap();
        first.map(Option::unwrap)
    }

    #[cfg(windows)]
    #[test]
    fn cold_readonly_keeps_sidecars_private() {
        let value = cold_readonly_round_trip(test_spec().require_current_schema, |db| {
            Ok(db.query_row("SELECT count(*) FROM kv", [], |row| row.get(0))?)
        })
        .unwrap();
        assert_eq!(value, 1);
    }

    #[cfg(windows)]
    #[test]
    fn cold_readonly_keeps_sidecars_private_on_schema_error() {
        let error = cold_readonly_round_trip(
            |db| {
                Err(StoreError::UnsupportedSchema {
                    found: crate::pragma::user_version(db)?,
                    supported: 0,
                })
            },
            |_| panic!("must reject before reading"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            StoreError::UnsupportedSchema {
                found: 1,
                supported: 0
            }
        ));
    }

    #[cfg(windows)]
    #[test]
    fn cold_readonly_keeps_sidecars_private_on_callback_error() {
        let error = cold_readonly_round_trip(test_spec().require_current_schema, |_| {
            Err(StoreError::CorruptData("read failed".into()))
        })
        .unwrap_err();
        assert!(matches!(error, StoreError::CorruptData(msg) if msg == "read failed"));
    }

    #[cfg(windows)]
    #[test]
    fn reopen_and_write_in_non_private_parent_keeps_sidecars_private() {
        use vyane_core::securefile::{SecureTarget, private_problem};

        let dir = non_private_tempdir();
        let path = dir.path().join("reopen-sidecar.sqlite3");
        {
            let initial = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
            initial
                .write::<_, StoreError, _>(|conn| {
                    conn.execute("INSERT INTO kv (k, v) VALUES ('init', '1')", [])?;
                    Ok(())
                })
                .unwrap();
        }
        assert!(
            !crate::path::sqlite_sidecar(&path, "-wal").exists()
                && !crate::path::sqlite_sidecar(&path, "-shm").exists()
        );

        // Reopen with an already-migrated schema (`mutated == false`) and verify
        // both reopened and post-commit WAL sidecars are tightened.
        let reopened = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
        for suffix in ["-wal", "-shm"] {
            let sidecar = crate::path::sqlite_sidecar(&path, suffix);
            if sidecar.exists() {
                assert_eq!(
                    private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                    None,
                    "reopened {suffix} sidecar must be private immediately"
                );
            }
        }
        reopened
            .write::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('after-reopen', '2')", [])?;
                Ok(())
            })
            .unwrap();

        for suffix in ["-wal", "-shm"] {
            let sidecar = crate::path::sqlite_sidecar(&path, suffix);
            assert!(
                sidecar.exists(),
                "expected {suffix} sidecar to exist after commit"
            );
            assert_eq!(
                private_problem(SecureTarget::Path(&sidecar), None, false).unwrap(),
                None,
                "writer must keep {suffix} sidecar private after commit"
            );
        }

        // Wait past SecurityMonitor interval and verify steady-state read + write
        // + second attach stay healthy.
        std::thread::sleep(
            crate::pragma::DEFAULT_SECURITY_RECHECK_INTERVAL + Duration::from_millis(15),
        );
        let attached = SqliteEngine::open(&path, test_spec(), EngineConfig::default()).unwrap();
        let value: String = attached
            .read::<_, StoreError, _>(|conn| {
                Ok(
                    conn.query_row("SELECT v FROM kv WHERE k = 'after-reopen'", [], |row| {
                        row.get(0)
                    })?,
                )
            })
            .unwrap();
        assert_eq!(value, "2");
    }
}
