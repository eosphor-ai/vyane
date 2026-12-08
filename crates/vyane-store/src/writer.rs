use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;

use rusqlite::{Connection, TransactionBehavior};

use crate::{Result, StoreError};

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

type WriteJob = Box<dyn FnOnce(JobMode<'_>) -> Option<PendingReply> + Send>;

/// Dedicated SQLite writer thread with automatic `SAVEPOINT` group commit.
///
/// The writer connection keeps `PRAGMA synchronous = FULL` at all times.
/// Single writers pay zero artificial batch delay; concurrent writers arriving
/// while a commit is in flight coalesce into one `BEGIN IMMEDIATE ... COMMIT`
/// transaction so one `synchronous=FULL` fsync durably commits the whole batch
/// while preserving per-operation atomicity via savepoints.
pub(crate) struct WriterThread {
    sender: Option<Sender<WriteJob>>,
    handle: Option<JoinHandle<()>>,
}

impl WriterThread {
    pub(crate) fn spawn(
        connection: Connection,
        path: PathBuf,
        schema_check: SchemaCheckFn,
        max_batch: usize,
        tighten_sidecars: bool,
    ) -> Result<Self> {
        let max_batch = max_batch.max(1);
        let (sender, receiver) = mpsc::channel::<WriteJob>();
        let handle = std::thread::Builder::new()
            .name("vyane-store-writer".into())
            .spawn(move || {
                writer_loop(
                    connection,
                    path,
                    schema_check,
                    max_batch,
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
                Ok(Ok(value)) => Some(PendingReply {
                    deliver: Box::new(move |commit_result| {
                        let outcome = match commit_result {
                            Ok(()) => Ok(value),
                            Err(error) => Err(E::from(error)),
                        };
                        let _ = reply_tx.send(outcome);
                    }),
                }),
                Ok(Err(error)) => {
                    let _ = reply_tx.send(Err(error));
                    None
                }
                Err(_) => {
                    let _ = reply_tx.send(Err(E::from(StoreError::Io(std::io::Error::other(
                        "sqlite write operation panicked",
                    )))));
                    None
                }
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
    max_batch: usize,
    tighten_sidecars: bool,
    receiver: Receiver<WriteJob>,
) {
    let mut batch = Vec::with_capacity(max_batch);
    let mut sidecars_checked = false;

    while let Ok(first) = receiver.recv() {
        batch.clear();
        batch.push(first);
        while batch.len() < max_batch {
            match receiver.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }

        run_batch(
            &mut connection,
            &path,
            schema_check,
            tighten_sidecars && !sidecars_checked,
            &mut sidecars_checked,
            &mut batch,
        );
    }

    // Explicitly close the connection before the thread exits so every handle
    // is released before `WriterThread::drop` joins.
    drop(connection);
}

fn run_batch(
    connection: &mut Connection,
    path: &Path,
    schema_check: SchemaCheckFn,
    should_tighten_sidecars: bool,
    sidecars_checked: &mut bool,
    batch: &mut Vec<WriteJob>,
) {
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
            return;
        }
    };

    // Re-check schema under the SQLite writer lock so a concurrent process
    // upgrading user_version before BEGIN IMMEDIATE is always rejected.
    if let Err(error) = schema_check(&transaction) {
        fail_all(batch, error);
        return;
    }

    if batch.len() == 1 {
        let Some(job) = batch.pop() else {
            return;
        };
        let Some(reply) = job(JobMode::Run(&transaction)) else {
            let _ = transaction.rollback();
            return;
        };
        if should_tighten_sidecars {
            if let Err(error) = crate::path::validate_database_files(path) {
                let _ = transaction.rollback();
                (reply.deliver)(Err(error));
                return;
            }
            *sidecars_checked = true;
        }
        match transaction.commit() {
            Ok(()) => (reply.deliver)(Ok(())),
            Err(error) => (reply.deliver)(Err(StoreError::from(error))),
        }
        return;
    }

    // Group commit path: isolate each write operation in its own SAVEPOINT so a
    // logical error (CAS conflict, invalid state, constraint trigger) rolls back
    // only that operation while every valid operation commits together under one
    // `synchronous=FULL` fsync.
    let mut pending = Vec::with_capacity(batch.len());
    for job in batch.drain(..) {
        let mut savepoint = match transaction.savepoint() {
            Ok(sp) => sp,
            Err(error) => {
                let _ = job(JobMode::Fail(StoreError::from(error)));
                continue;
            }
        };
        match job(JobMode::Run(&savepoint)) {
            Some(reply) => match savepoint.commit() {
                Ok(()) => pending.push(reply),
                Err(error) => (reply.deliver)(Err(StoreError::from(error))),
            },
            None => {
                let _ = savepoint.rollback();
            }
        }
    }

    if pending.is_empty() {
        let _ = transaction.rollback();
        return;
    }

    if should_tighten_sidecars {
        if let Err(error) = crate::path::validate_database_files(path) {
            let _ = transaction.rollback();
            fail_pending(pending, error);
            return;
        }
        *sidecars_checked = true;
    }

    match transaction.commit() {
        Ok(()) => {
            for reply in pending {
                (reply.deliver)(Ok(()));
            }
        }
        Err(error) => {
            fail_pending(pending, StoreError::from(error));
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
