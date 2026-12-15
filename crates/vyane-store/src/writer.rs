use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior};

use crate::{EngineConfig, Result, StoreError};

/// Schema verification callback run inside `BEGIN IMMEDIATE` before any write
/// batch touches the database.
pub(crate) type SchemaCheckFn = fn(&Connection) -> Result<()>;

enum JobMode<'a> {
    Run(&'a Connection),
    Fail(StoreError),
}

struct PendingReply {
    deliver: Box<dyn FnOnce(Result<()>) + Send>,
}

enum JobOutcome {
    /// Operation succeeded inside its transaction/savepoint and awaits outer
    /// commit (plus any post-commit sidecar tightening).
    Committed(PendingReply),
    /// Operation returned a logical error or panicked; roll back only this
    /// savepoint and defer the error reply until after the outer transaction
    /// commits whenever an earlier sibling mutated state in the same batch.
    Aborted(PendingReply),
}

type WriteJob = Box<dyn FnOnce(JobMode<'_>) -> Option<JobOutcome> + Send>;

/// Dedicated SQLite writer thread with automatic `SAVEPOINT` group commit.
///
/// The writer keeps the configured WAL sync mode.
/// Single writers pay zero artificial batch delay; concurrent writers arriving
/// while a commit is in flight coalesce into one `BEGIN IMMEDIATE ... COMMIT`
/// transaction while preserving per-operation atomicity via savepoints.
pub(crate) struct WriterThread {
    sender: Option<Sender<WriteJob>>,
    handle: Option<JoinHandle<()>>,
}

impl WriterThread {
    pub(crate) fn spawn(
        connection: Connection,
        path: PathBuf,
        schema_check: SchemaCheckFn,
        config: EngineConfig,
        tighten_sidecars: bool,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::channel::<WriteJob>();
        let handle = std::thread::Builder::new()
            .name("vyane-store-writer".into())
            .spawn(move || {
                writer_loop(
                    connection,
                    path,
                    schema_check,
                    config,
                    tighten_sidecars,
                    receiver,
                );
            })?;
        Ok(Self {
            sender: Some(sender),
            handle: Some(handle),
        })
    }

    pub(crate) fn execute<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        T: Send + 'static,
        E: From<StoreError> + Send + 'static,
        F: FnOnce(&Connection) -> std::result::Result<T, E> + Send + 'static,
    {
        let (reply_tx, reply_rx) = mpsc::sync_channel::<std::result::Result<T, E>>(1);
        let job: WriteJob = Box::new(move |mode| match mode {
            JobMode::Fail(error) => {
                let _ = reply_tx.send(Err(E::from(error)));
                None
            }
            JobMode::Run(conn) => match catch_unwind(AssertUnwindSafe(|| operation(conn))) {
                Ok(Ok(value)) => Some(JobOutcome::Committed(PendingReply {
                    deliver: Box::new(move |commit_result| {
                        let outcome = match commit_result {
                            Ok(()) => Ok(value),
                            Err(error) => Err(E::from(error)),
                        };
                        let _ = reply_tx.send(outcome);
                    }),
                })),
                Ok(Err(error)) => Some(JobOutcome::Aborted(PendingReply {
                    deliver: Box::new(move |commit_result| {
                        let outcome = match commit_result {
                            Ok(()) => Err(error),
                            Err(commit_error) => Err(E::from(commit_error)),
                        };
                        let _ = reply_tx.send(outcome);
                    }),
                })),
                Err(_) => Some(JobOutcome::Aborted(PendingReply {
                    deliver: Box::new(move |commit_result| {
                        let outcome = match commit_result {
                            Ok(()) => Err(E::from(StoreError::Io(std::io::Error::other(
                                "sqlite write operation panicked",
                            )))),
                            Err(commit_error) => Err(E::from(commit_error)),
                        };
                        let _ = reply_tx.send(outcome);
                    }),
                })),
            },
        });

        let Some(sender) = &self.sender else {
            return Err(E::from(StoreError::Io(std::io::Error::other(
                "sqlite writer thread is shut down",
            ))));
        };
        if sender.send(job).is_err() {
            return Err(E::from(StoreError::Io(std::io::Error::other(
                "sqlite writer thread channel closed",
            ))));
        }
        reply_rx.recv().unwrap_or_else(|_| {
            Err(E::from(StoreError::Io(std::io::Error::other(
                "sqlite writer thread dropped reply",
            ))))
        })
    }
}

impl Drop for WriterThread {
    fn drop(&mut self) {
        // Closing the channel signals the writer thread to exit and close its
        // SQLite connection cleanly before `drop` returns.
        self.sender.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn writer_loop(
    mut connection: Connection,
    path: PathBuf,
    schema_check: SchemaCheckFn,
    config: EngineConfig,
    tighten_sidecars: bool,
    receiver: Receiver<WriteJob>,
) {
    let max_batch = config.max_write_batch.max(1);
    let mut batch = Vec::with_capacity(max_batch);
    let mut commits = 0;
    let mut idle = None;
    loop {
        let first = match idle {
            None => match receiver.recv() {
                Ok(job) => job,
                Err(_) => break,
            },
            Some(delay) => match receiver.recv_timeout(delay) {
                Ok(job) => job,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // SQLite arbitrates readers in every process. Never wait
                    // behind a snapshot or truncate a WAL by hand.
                    if idle_checkpoint(&connection, config.busy_timeout) {
                        idle = None;
                        commits = 0;
                    } else {
                        idle = Some((delay * 2).min(Duration::from_secs(5)));
                    }
                    continue;
                }
            },
        };
        batch.clear();
        batch.push(first);
        while batch.len() < max_batch {
            match receiver.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }

        if run_batch(
            &mut connection,
            &path,
            schema_check,
            tighten_sidecars,
            &mut batch,
        ) {
            idle = Some(Duration::from_millis(500));
            commits += 1;
            if commits == 256 {
                // The frame-based SQLite auto-checkpoint also handles a
                // single oversized batch. Maintenance cannot undo a commit.
                let _ = checkpoint(&connection, "PRAGMA wal_checkpoint(PASSIVE)");
                commits = 0;
            }
        }
    }

    // Explicitly close the connection before the thread exits so every handle
    // is released before `WriterThread::drop` joins.
    drop(connection);
}

fn checkpoint(db: &Connection, pragma: &str) -> rusqlite::Result<bool> {
    db.query_row(pragma, [], |row| {
        let (busy, frames, copied): (i64, i64, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
        Ok(busy == 0 && frames >= 0 && frames == copied)
    })
}

fn idle_checkpoint(db: &Connection, timeout: Duration) -> bool {
    if !checkpoint(db, "PRAGMA wal_checkpoint(PASSIVE)").unwrap_or(false)
        || db.busy_timeout(Duration::ZERO).is_err()
    {
        return false;
    }
    let done = checkpoint(db, "PRAGMA wal_checkpoint(TRUNCATE)").unwrap_or(false);
    db.busy_timeout(timeout).is_ok() && done
}

// True only for a committed batch. Never schedule maintenance on a rollback.
fn run_batch(
    connection: &mut Connection,
    path: &Path,
    schema_check: SchemaCheckFn,
    tighten_sidecars: bool,
    batch: &mut Vec<WriteJob>,
) -> bool {
    let mut transaction = match connection.transaction_with_behavior(TransactionBehavior::Immediate)
    {
        Ok(tx) => tx,
        Err(error) => {
            let message = error.to_string();
            for job in batch.drain(..) {
                let _ = job(JobMode::Fail(StoreError::Sqlite(
                    rusqlite::Error::SqliteFailure(
                        error.sqlite_error().copied().unwrap_or_else(|| {
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR)
                        }),
                        Some(message.clone()),
                    ),
                )));
            }
            return false;
        }
    };

    // Re-check schema under the SQLite writer lock so a concurrent process
    // upgrading user_version before BEGIN IMMEDIATE is always rejected.
    if let Err(error) = schema_check(&transaction) {
        fail_all(batch, error);
        return false;
    }

    if batch.len() == 1 {
        let Some(job) = batch.pop() else {
            return false;
        };
        let reply = match job(JobMode::Run(&transaction)) {
            Some(JobOutcome::Committed(reply)) => reply,
            Some(JobOutcome::Aborted(reply)) => {
                let _ = transaction.rollback();
                (reply.deliver)(Ok(()));
                return false;
            }
            None => {
                let _ = transaction.rollback();
                return false;
            }
        };
        if tighten_sidecars && let Err(error) = crate::path::validate_database_files(path) {
            let _ = transaction.rollback();
            (reply.deliver)(Err(error));
            return false;
        }
        let outcome = match transaction.commit() {
            Ok(()) if tighten_sidecars => crate::path::validate_after_commit(path),
            Ok(()) => Ok(()),
            Err(error) => Err(StoreError::from(error)),
        };
        let committed = outcome.is_ok();
        (reply.deliver)(outcome);
        return committed;
    }

    // Group commit path: isolate each write operation in its own SAVEPOINT so a
    // logical error (CAS conflict, invalid state, constraint trigger) rolls back
    // only that operation while every valid operation commits together under one
    // commit. Aborted siblings that ran after an earlier
    // sibling committed a savepoint wait for the outer `COMMIT` (and post-commit
    // sidecar tightening) before receiving their error so follow-up WAL reads
    // always observe the winning sibling's committed row.
    let mut pending = Vec::with_capacity(batch.len());
    let mut has_committed = false;
    for job in batch.drain(..) {
        let mut savepoint = match transaction.savepoint() {
            Ok(sp) => sp,
            Err(error) => {
                let _ = job(JobMode::Fail(StoreError::from(error)));
                continue;
            }
        };
        match job(JobMode::Run(&savepoint)) {
            Some(JobOutcome::Committed(reply)) => match savepoint.commit() {
                Ok(()) => {
                    has_committed = true;
                    pending.push(reply);
                }
                Err(error) => {
                    let error = StoreError::from(error);
                    if has_committed {
                        pending.push(PendingReply {
                            deliver: Box::new(move |commit_result| match commit_result {
                                Ok(()) => (reply.deliver)(Err(error)),
                                Err(commit_error) => (reply.deliver)(Err(commit_error)),
                            }),
                        });
                    } else {
                        (reply.deliver)(Err(error));
                    }
                }
            },
            Some(JobOutcome::Aborted(reply)) => {
                let _ = savepoint.rollback();
                if has_committed {
                    pending.push(reply);
                } else {
                    (reply.deliver)(Ok(()));
                }
            }
            None => {
                let _ = savepoint.rollback();
            }
        }
    }

    if !has_committed {
        let _ = transaction.rollback();
        return false;
    }

    if tighten_sidecars && let Err(error) = crate::path::validate_database_files(path) {
        let _ = transaction.rollback();
        fail_pending(pending, error);
        return false;
    }

    match transaction.commit() {
        Ok(()) => {
            if tighten_sidecars && let Err(error) = crate::path::validate_after_commit(path) {
                fail_pending(pending, error);
                return false;
            }
            for reply in pending {
                (reply.deliver)(Ok(()));
            }
            true
        }
        Err(error) => {
            fail_pending(pending, StoreError::from(error));
            false
        }
    }
}

fn clone_store_error(error: &StoreError) -> StoreError {
    match error {
        StoreError::InvalidInput(msg) => StoreError::InvalidInput(msg.clone()),
        StoreError::UnsupportedSchema { found, supported } => StoreError::UnsupportedSchema {
            found: *found,
            supported: *supported,
        },
        StoreError::CorruptData(msg) => StoreError::CorruptData(msg.clone()),
        StoreError::Sqlite(err) => {
            if let Some(code) = err.sqlite_error().copied() {
                StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, Some(err.to_string())))
            } else {
                StoreError::Io(std::io::Error::other(err.to_string()))
            }
        }
        StoreError::Io(err) => StoreError::Io(std::io::Error::new(err.kind(), err.to_string())),
    }
}

fn fail_all(batch: &mut Vec<WriteJob>, error: StoreError) {
    let mut jobs = batch.drain(..).peekable();
    let mut error = Some(error);
    while let Some(job) = jobs.next() {
        let err = if jobs.peek().is_some() {
            error
                .as_ref()
                .map(clone_store_error)
                .unwrap_or_else(|| StoreError::Io(std::io::Error::other("write batch failed")))
        } else {
            error
                .take()
                .unwrap_or_else(|| StoreError::Io(std::io::Error::other("write batch failed")))
        };
        let _ = job(JobMode::Fail(err));
    }
}

fn fail_pending(pending: Vec<PendingReply>, error: StoreError) {
    let mut replies = pending.into_iter().peekable();
    let mut error = Some(error);
    while let Some(reply) = replies.next() {
        let err = if replies.peek().is_some() {
            error
                .as_ref()
                .map(clone_store_error)
                .unwrap_or_else(|| StoreError::Io(std::io::Error::other("commit failed")))
        } else {
            error
                .take()
                .unwrap_or_else(|| StoreError::Io(std::io::Error::other("commit failed")))
        };
        (reply.deliver)(Err(err));
    }
}

#[cfg(all(test, windows))]
#[allow(clippy::unwrap_used)]
mod windows_tests {
    use std::process::Command;

    use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};

    use super::*;
    use crate::path::{
        open_database_unchecked, prepare_database_path, sqlite_sidecar, validate_database_files,
    };
    use crate::pragma::{EngineConfig, configure_writer_connection, enable_wal};

    #[test]
    fn writer_tightens_sidecars_on_first_commit_and_subsequent_batches() {
        let dir = tempfile::tempdir().unwrap();
        let grant = Command::new("icacls")
            .arg(dir.path())
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)R")
            .output()
            .expect("run icacls /grant");
        assert!(grant.status.success());
        assert_eq!(
            private_problem(SecureTarget::Path(dir.path()), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        let path = dir.path().join("writer-sidecars.sqlite3");
        {
            prepare_database_path(&path).unwrap();
            let conn = open_database_unchecked(&path).unwrap();
            enable_wal(&conn).unwrap();
            configure_writer_connection(&conn, &EngineConfig::default()).unwrap();
            conn.execute_batch("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);")
                .unwrap();
            validate_database_files(&path).unwrap();
        }
        let wal = sqlite_sidecar(&path, "-wal");
        let shm = sqlite_sidecar(&path, "-shm");
        assert!(!wal.exists() && !shm.exists());

        // Reopen with a raw writer connection (without post-open sidecar
        // tightening) so the writer thread must tighten the inherited sidecars
        // on its first commit and again on subsequent batches.
        let conn = open_database_unchecked(&path).unwrap();
        configure_writer_connection(&conn, &EngineConfig::default()).unwrap();

        let writer = WriterThread::spawn(
            conn,
            path.clone(),
            |_| Ok(()),
            EngineConfig::default(),
            true,
        )
        .unwrap();
        writer
            .execute::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('k1', 'v1')", [])?;
                Ok(())
            })
            .unwrap();
        assert!(wal.exists() && shm.exists());
        assert_eq!(
            private_problem(SecureTarget::Path(&wal), None, false).unwrap(),
            None,
            "first commit must tighten newly created -wal sidecar"
        );
        assert_eq!(
            private_problem(SecureTarget::Path(&shm), None, false).unwrap(),
            None,
            "first commit must tighten newly created -shm sidecar"
        );

        // Simulate a sidecar inheriting the non-private parent ACL after a
        // subsequent recreation; later write batches must still tighten it
        // instead of being suppressed by a one-shot flag.
        let reset = Command::new("icacls")
            .arg(&wal)
            .arg("/reset")
            .output()
            .expect("run icacls /reset");
        assert!(reset.status.success());
        assert_eq!(
            private_problem(SecureTarget::Path(&wal), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );

        writer
            .execute::<_, StoreError, _>(|conn| {
                conn.execute("INSERT INTO kv (k, v) VALUES ('k2', 'v2')", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&wal), None, false).unwrap(),
            None,
            "subsequent write batch must tighten recreated non-private -wal sidecar"
        );
    }
}
