//! `vyane wake-dlq`: print a read-only view of a persisted wake dead-letter
//! snapshot.
//!
//! The command loads the snapshot through
//! [`vyane_broker::FileDeadLetterStore::load`], so every check of that loader
//! applies: a symlinked, non-regular, non-private, oversized, wrong-schema, or
//! malformed file is refused. Unlike the loader, a missing file is an error
//! here, because an operator who names a path expects a snapshot to be there.
//!
//! The command never writes, creates, or repairs the snapshot. Error text
//! never includes the path, a stored value, or file content.

use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use chrono::SecondsFormat;
use serde::Serialize;
use vyane_broker::{
    DeadLetterRecord, FileDeadLetterStore, MAX_DEAD_LETTER_CAPACITY, WakeStoreError,
};

use crate::cli::WakeDlqArgs;

const USAGE_ERROR: u8 = 2;

/// One dead-letter record as printed by the command.
///
/// The envelope summary and the idempotency keys are deliberately left out:
/// operators need to know which event failed and why, not its payload.
#[derive(Debug, Serialize)]
struct RecordView {
    id: u64,
    event_id: String,
    event_type: String,
    category: &'static str,
    source_label: String,
    sender: String,
    target: String,
    attempts: usize,
    failure_class: &'static str,
    last_error_code: &'static str,
    last_error_summary: String,
    occurred_at: String,
    dead_lettered_at: String,
}

impl RecordView {
    fn from_record(record: &DeadLetterRecord) -> Self {
        let envelope = &record.envelope;
        Self {
            id: record.id,
            event_id: envelope.event_id.clone(),
            event_type: envelope.event_type.clone(),
            category: envelope.category.as_str(),
            source_label: envelope.source_label.clone(),
            sender: record.sender.clone(),
            target: record.target.clone(),
            attempts: record.attempts,
            failure_class: record.failure_class.as_str(),
            last_error_code: record.last_error_code,
            last_error_summary: record.last_error_summary.clone(),
            occurred_at: envelope
                .occurred_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            dead_lettered_at: record
                .dead_lettered_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        }
    }
}

#[derive(Debug, Serialize)]
struct SuccessView {
    status: &'static str,
    total: usize,
    returned: usize,
    evicted_count: u64,
    records: Vec<RecordView>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    code: &'static str,
    message: &'static str,
}

#[derive(Debug, Serialize)]
struct ErrorView {
    status: &'static str,
    error: ErrorBody,
}

/// A load failure reduced to a stable code and a fixed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoadFailure {
    code: &'static str,
    message: &'static str,
}

pub fn run(args: WakeDlqArgs) -> Result<ExitCode> {
    match load(&args.path) {
        Ok(store) => Ok(print_success(&store, args.limit, args.json)),
        Err(failure) => Ok(print_failure(failure, args.json)),
    }
}

fn load(path: &Path) -> Result<FileDeadLetterStore, LoadFailure> {
    // The loader treats a missing file as an empty queue. An inspection
    // command must not hide a mistyped path behind an empty result.
    if let Err(error) = std::fs::symlink_metadata(path)
        && error.kind() == io::ErrorKind::NotFound
    {
        return Err(LoadFailure {
            code: "not_found",
            message: "wake dead-letter snapshot does not exist",
        });
    }
    // Load at the largest capacity so no stored record is dropped from view.
    FileDeadLetterStore::load(path, MAX_DEAD_LETTER_CAPACITY).map_err(|error| classify(&error))
}

fn classify(error: &WakeStoreError) -> LoadFailure {
    let (code, message) = match error {
        WakeStoreError::Symlink => (
            "symlink",
            "wake dead-letter snapshot is a symlink or junction and was refused",
        ),
        WakeStoreError::NotAFile => (
            "not_a_file",
            "wake dead-letter snapshot is not a regular file",
        ),
        WakeStoreError::NotPrivate(_) => (
            "not_private",
            "wake dead-letter snapshot is not private to the current user",
        ),
        WakeStoreError::TooLarge { .. } => (
            "too_large",
            "wake dead-letter snapshot exceeds the size limit",
        ),
        WakeStoreError::Schema => (
            "schema",
            "wake dead-letter snapshot has an unsupported schema or version",
        ),
        WakeStoreError::Malformed(_) => ("malformed", "wake dead-letter snapshot is malformed"),
        WakeStoreError::Io { .. } => ("io", "wake dead-letter snapshot could not be read"),
        _ => (
            "unreadable",
            "wake dead-letter snapshot could not be loaded",
        ),
    };
    LoadFailure { code, message }
}

/// Newest records first, at most `limit` of them.
fn newest(store: &FileDeadLetterStore, limit: usize) -> Vec<RecordView> {
    store
        .list()
        .iter()
        .rev()
        .take(limit)
        .map(RecordView::from_record)
        .collect()
}

fn print_success(store: &FileDeadLetterStore, limit: usize, json: bool) -> ExitCode {
    let records = newest(store, limit);
    let view = SuccessView {
        status: "success",
        total: store.len(),
        returned: records.len(),
        evicted_count: store.queue().evicted_count(),
        records,
    };
    if json {
        let mut bytes = match serde_json::to_vec(&view) {
            Ok(bytes) => bytes,
            Err(_) => return write_failed(),
        };
        bytes.push(b'\n');
        return if write_stdout(&bytes) {
            ExitCode::SUCCESS
        } else {
            write_failed()
        };
    }
    if write_stdout(format_human(&view).as_bytes()) {
        ExitCode::SUCCESS
    } else {
        write_failed()
    }
}

fn format_human(view: &SuccessView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "dead letters: {} stored, {} shown (newest first), {} evicted",
        view.total, view.returned, view.evicted_count
    );
    for record in &view.records {
        let _ = writeln!(
            out,
            "#{} {} target={} class={} attempts={} code={} at={}",
            record.id,
            terminal_safe(&record.event_id),
            terminal_safe(&record.target),
            record.failure_class,
            record.attempts,
            record.last_error_code,
            record.dead_lettered_at,
        );
        let _ = writeln!(
            out,
            "    error: {}",
            terminal_safe(&record.last_error_summary)
        );
    }
    out
}

/// Escape control characters so stored text cannot drive the terminal.
fn terminal_safe(value: &str) -> String {
    value
        .chars()
        .flat_map(|ch| {
            if ch.is_control() {
                ch.escape_default().collect::<Vec<_>>()
            } else {
                vec![ch]
            }
        })
        .collect()
}

fn print_failure(failure: LoadFailure, json: bool) -> ExitCode {
    if json {
        let view = ErrorView {
            status: "error",
            error: ErrorBody {
                code: failure.code,
                message: failure.message,
            },
        };
        if let Ok(mut bytes) = serde_json::to_vec(&view) {
            bytes.push(b'\n');
            let _ = write_stdout(&bytes);
        }
    } else {
        let _ = writeln!(
            io::stderr(),
            "{}",
            crate::output::format_error_line(&format!("{} ({})", failure.message, failure.code))
        );
    }
    ExitCode::from(USAGE_ERROR)
}

fn write_stdout(bytes: &[u8]) -> bool {
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes).is_ok() && stdout.flush().is_ok()
}

fn write_failed() -> ExitCode {
    let _ = writeln!(io::stderr(), "wake dead-letter view could not be written");
    ExitCode::from(USAGE_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_never_names_stored_values() {
        let failure = classify(&WakeStoreError::Malformed("last_error_summary"));
        assert_eq!(failure.code, "malformed");
        assert!(!failure.message.contains("last_error_summary"));
        assert_eq!(classify(&WakeStoreError::Symlink).code, "symlink");
        assert_eq!(classify(&WakeStoreError::Schema).code, "schema");
    }

    #[test]
    fn terminal_safe_escapes_controls_only() {
        assert_eq!(terminal_safe("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(terminal_safe("café ok"), "café ok");
    }
}
