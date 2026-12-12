//! Append-only JSONL run ledger.
//!
//! [`JsonlLedger`] stores one [`RunRecord`] per line in a single file. Each
//! append:
//!
//! 1. serializes the record to one line terminated by `\n`,
//! 2. takes the shared in-process mutex and the exclusive `fs4` lock on the
//!    sidecar file beside the live ledger,
//! 3. takes an **advisory exclusive file lock** (`fs4`) on the data file so a
//!    binary that has not upgraded yet still excludes this writer during the
//!    single-version window,
//! 4. writes one `\n` first when the file is non-empty and does not already
//!    end in one, so a torn tail cannot stick to the new record, and
//! 5. writes the whole line with a single `write_all`, unlocks the data file,
//!    then releases the sidecar lock.
//!
//! The run ledger append and the monthly rotation share one lock beside the
//! live file. Opening the data file in append mode makes the offset-plus-write
//! atomic at the OS level too, so even a stray writer that bypassed the lock
//! could not interleave a single line. The critical section is deliberately
//! tight: lock → check handles → repair the line boundary → write → unlock.
//!
//! One `JsonlLedger` keeps its sidecar and data handles open between appends:
//! on hosts whose file-system filters scan a file when a writer closes it,
//! the close was most of the cost of an append. After taking the sidecar lock
//! the append checks that both handles still name the sidecar and live paths
//! and reopens any that a rotation, removal or replacement changed, so a
//! record never lands in a file that is no longer the live ledger.
//!
//! Durability caveat: appends are **not** fsynced. The guarantee is
//! consistency against concurrent readers and writers, not durability across
//! an OS crash or power loss — a record acknowledged inside the crash window
//! may be lost with the page cache. Crash-durable accounting is a deliberate
//! non-goal for the plain-files v0.1 backend.
//!
//! `query` reads the file and walks it **most-recent-first**. A line that fails
//! to parse is counted and skipped, never fatal. A complete JSON value followed
//! by a corrupt tail on that same line is kept; only the tail is counted, so
//! the tail cannot hide the value or any earlier line. Reading takes no lock;
//! a race with an in-flight append uses that same path.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(unix, windows))]
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fs4::fs_std::FileExt;
use vyane_core::error::{ErrorKind, Result, VyaneError};
use vyane_core::{Ledger, RunQuery, RunRecord};

/// Chunk size for reverse-scanning JSONL ledgers from EOF (64 KiB).
const REVERSE_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Append-only JSONL [`Ledger`] backed by a single file.
pub struct JsonlLedger {
    path: PathBuf,
    /// Count of non-empty lines that failed to parse during the most recent
    /// [`JsonlLedger::query`]. Reset at the start of every query, so it always
    /// reflects that one call. Tests assert on it; production code may read it
    /// for cheap corruption monitoring.
    skipped_lines: AtomicU64,
    /// Sidecar and data handles reused across appends; see
    /// [`crate::live_file::LiveAppender`].
    #[cfg(any(unix, windows))]
    appender: Arc<Mutex<Option<crate::live_file::LiveAppender>>>,
}

impl JsonlLedger {
    /// Create a ledger backed at `path`. The file (and parent layout) is
    /// created lazily on the first append, so this never touches the disk.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            skipped_lines: AtomicU64::new(0),
            #[cfg(any(unix, windows))]
            appender: Arc::new(Mutex::new(None)),
        }
    }

    /// Path of the backing JSONL file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Number of non-empty lines skipped as corrupt during the most recent
    /// `query` (see the type-level docs).
    #[must_use]
    pub fn skipped_lines(&self) -> u64 {
        self.skipped_lines.load(Ordering::Relaxed)
    }

    /// Append `record` unless the live file already holds a record with the
    /// same `run_id`, and report whether this call appended it.
    ///
    /// The scan and the append run under the live-ledger lock that every
    /// append and the monthly rotation take, so callers racing to add the same
    /// run (in this process or another) leave exactly one line. Records that a
    /// rotation already moved into the history archive are not consulted.
    /// This is blocking file I/O; it is meant for rare reconciliation writes,
    /// because it reads the whole live file.
    pub fn append_if_run_absent_blocking(&self, record: &RunRecord) -> Result<bool> {
        let mut line = serde_json::to_vec(record).map_err(|e| {
            VyaneError::with_source(ErrorKind::Io, "serialize run record for ledger", e)
        })?;
        line.push(b'\n');
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        crate::live_file::with_live_lock(&self.path, crate::live_file::LiveLockWait::Block, || {
            let (existing, _) = Self::query_blocking(&self.path, RunQuery::default())?;
            if existing
                .iter()
                .any(|existing| existing.run_id == record.run_id)
            {
                return Ok(false);
            }
            let mut file = open_live_for_append(&self.path)?;
            write_record_line_to(&mut file, &line)?;
            Ok(true)
        })
    }

    /// Synchronous core of [`Ledger::query`]: reverse-scan the file in fixed
    /// chunks from EOF, apply `query`'s filters, and return the matching
    /// records plus the count of corrupt lines that were skipped. A missing
    /// file is an empty ledger, not an error.
    fn query_blocking(path: &Path, query: RunQuery) -> Result<(Vec<RunRecord>, u64)> {
        Self::query_blocking_with_chunk_size(path, query, REVERSE_READ_CHUNK_BYTES)
    }

    fn query_blocking_with_chunk_size(
        path: &Path,
        query: RunQuery,
        chunk_size: usize,
    ) -> Result<(Vec<RunRecord>, u64)> {
        if query
            .since
            .zip(query.until)
            .is_some_and(|(since, until)| since > until)
        {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "since must not be later than until",
            ));
        }
        if query.limit == Some(0) {
            return Ok((Vec::new(), 0));
        }
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), 0));
            }
            Err(e) => return Err(e.into()),
        };

        // Snapshot EOF once so concurrent appends do not shift our backward
        // cursor. Empty files carry no records.
        let mut cursor = file.seek(SeekFrom::End(0))?;
        if cursor == 0 {
            return Ok((Vec::new(), 0));
        }

        // Most-recent records are appended last, so walk the file backwards in
        // chunks from EOF. `limit` caps how many *matching* records we collect,
        // not how many we scan; `None` means return every match.
        let limit = query.limit.unwrap_or(usize::MAX);
        let chunk_size = chunk_size.max(1);
        let mut out: Vec<RunRecord> = Vec::with_capacity(query.limit.unwrap_or(0).min(1024));
        let mut skipped = 0u64;
        let mut buf = vec![0u8; chunk_size];
        // Partial line suffix carried from the start of the previous
        // (higher-offset) chunk, stored in reverse byte order so multi-chunk
        // lines reassemble in O(line_len) without quadratic prepends. Because
        // UTF-8 multi-byte code units are all >= 0x80, splitting raw bytes on
        // ASCII `\n` (0x0A) never breaks a UTF-8 character across lines.
        let mut carry_rev: Vec<u8> = Vec::new();

        while cursor > 0 {
            let to_read = usize::try_from(cursor.min(chunk_size as u64)).unwrap_or(chunk_size);
            let start = cursor - to_read as u64;
            file.seek(SeekFrom::Start(start))?;
            file.read_exact(&mut buf[..to_read])?;
            cursor = start;

            let data = &buf[..to_read];
            let mut parts = data.rsplit(|&byte| byte == b'\n');
            let Some(tail) = parts.next() else {
                continue;
            };

            let Some(next_part) = parts.next() else {
                // This chunk contains no `\n`: accumulate into `carry_rev`.
                carry_rev.extend(tail.iter().rev().copied());
                if cursor == 0 {
                    carry_rev.reverse();
                    let stop =
                        process_physical_line(&carry_rev, &query, limit, &mut out, &mut skipped);
                    carry_rev.clear();
                    if stop {
                        break;
                    }
                }
                continue;
            };

            // At least one `\n` exists in `data`.
            // 1) `tail` (bytes after the last `\n` in this chunk) joins with
            //    `carry_rev` to form a complete line.
            let stop = if carry_rev.is_empty() {
                process_physical_line(tail, &query, limit, &mut out, &mut skipped)
            } else {
                carry_rev.extend(tail.iter().rev().copied());
                carry_rev.reverse();
                let stop = process_physical_line(&carry_rev, &query, limit, &mut out, &mut skipped);
                carry_rev.clear();
                stop
            };
            if stop {
                break;
            }

            // 2) Walk all remaining segments in this chunk. Every segment
            //    except the final one (bytes before the first `\n`) is a
            //    complete line fully contained inside `data`.
            let mut pending = next_part;
            for part in parts {
                if process_physical_line(pending, &query, limit, &mut out, &mut skipped) {
                    return Ok((out, skipped));
                }
                pending = part;
            }

            // 3) `pending` is the prefix before the first `\n` in this chunk.
            //    At offset 0 it is the first line of the file; otherwise save
            //    it in `carry_rev` to join with the preceding chunk.
            if cursor == 0 {
                if process_physical_line(pending, &query, limit, &mut out, &mut skipped) {
                    break;
                }
            } else {
                carry_rev.extend(pending.iter().rev().copied());
            }
        }

        Ok((out, skipped))
    }
}

/// Append on targets without a portable file identity: open, lock, write and
/// close on every append.
#[cfg(not(any(unix, windows)))]
fn append_uncached(path: &Path, line: &[u8]) -> Result<()> {
    crate::live_file::with_live_lock(path, crate::live_file::LiveLockWait::Block, || {
        let mut file = open_live_for_append(path)?;
        write_record_line_to(&mut file, line)
    })
}

/// Open the live data file the way every append opens it.
///
/// `append(true)` implies write access and opens with O_APPEND, so every
/// write lands at EOF. Read access lets us see the last byte and, on Windows,
/// satisfies LockFileEx (append-only access cannot take that lock).
pub(crate) fn open_live_for_append(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    options.open(path)
}

/// Write one record line under the data-file flock. The caller already holds
/// the sidecar lock.
///
/// Keep the advisory exclusive flock on the data file so a binary that has
/// not taken the sidecar lock yet still excludes this writer during the
/// single-version window. The flock is released before this returns, which
/// is before the sidecar lock is released, including on error and panic.
pub(crate) fn write_record_line_to(file: &mut File, line: &[u8]) -> Result<()> {
    file.lock_exclusive()?;
    let mut held = DataLock(Some(file));
    let written = (|| {
        let file = held.file();
        if missing_trailing_newline(file)? {
            file.write_all(b"\n")?;
        }
        file.write_all(line).and_then(|()| file.flush())
    })();
    let unlocked = held.release();
    written?;
    unlocked?;
    Ok(())
}

/// Releases the data-file flock on every exit, including `?` and panic. The
/// handle stays cached and open, so dropping it would not release the lock.
struct DataLock<'a>(Option<&'a mut File>);

impl DataLock<'_> {
    fn file(&mut self) -> &mut File {
        self.0
            .as_deref_mut()
            .unwrap_or_else(|| unreachable!("data lock used after release"))
    }

    fn release(mut self) -> std::io::Result<()> {
        match self.0.take() {
            Some(file) => FileExt::unlock(file),
            None => Ok(()),
        }
    }
}

impl Drop for DataLock<'_> {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            let _ = FileExt::unlock(file);
        }
    }
}

/// Whether a non-empty file does not end in `\n`.
///
/// An empty file is already on a line boundary, so the first record must not
/// grow a leading blank line.
fn missing_trailing_newline(file: &mut std::fs::File) -> std::io::Result<bool> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0_u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

#[async_trait]
impl Ledger for JsonlLedger {
    async fn append(&self, record: &RunRecord) -> Result<()> {
        // Serialize once, outside the lock, so the critical section stays tight.
        let mut line = serde_json::to_vec(record).map_err(|e| {
            VyaneError::with_source(ErrorKind::Io, "serialize run record for ledger", e)
        })?;
        line.push(b'\n');
        let path = self.path.clone();
        #[cfg(any(unix, windows))]
        let appender = Arc::clone(&self.appender);
        // File I/O is blocking; run it off the async executor.
        tokio::task::spawn_blocking(move || {
            #[cfg(any(unix, windows))]
            {
                crate::live_file::append_line_cached(&path, &appender, &line)
            }
            #[cfg(not(any(unix, windows)))]
            {
                append_uncached(&path, &line)
            }
        })
        .await
        .map_err(|join_err| VyaneError::new(ErrorKind::Io, join_err.to_string()))?
    }

    async fn query(&self, query: RunQuery) -> Result<Vec<RunRecord>> {
        let path = self.path.clone();
        let (records, skipped) =
            tokio::task::spawn_blocking(move || Self::query_blocking(&path, query))
                .await
                .map_err(|join_err| VyaneError::new(ErrorKind::Io, join_err.to_string()))??;
        self.skipped_lines.store(skipped, Ordering::Relaxed);
        Ok(records)
    }
}

/// Process one physical line slice in reverse-scan order.
///
/// Returns `true` when `out.len() >= limit` and the caller may stop scanning.
fn process_physical_line(
    raw_line: &[u8],
    query: &RunQuery,
    limit: usize,
    out: &mut Vec<RunRecord>,
    skipped: &mut u64,
) -> bool {
    let Some(line) = query_line(raw_line) else {
        return false;
    };
    // Fast path: clean single-record lines avoid allocating an intermediate Vec.
    // `from_slice` fails if any trailing bytes exist, so concatenated records
    // or corrupt tails fall through to `records_on_line` with identical semantics.
    if let Ok(record) = serde_json::from_slice::<RunRecord>(line) {
        if matches_query(&record, query) {
            out.push(record);
            return out.len() >= limit;
        }
        return false;
    }

    let (records, corrupt) = records_on_line(line);
    if corrupt {
        // Unparseable bytes: count them so a caller can detect corruption.
        // Never panic, and never discard a value already parsed ahead of the tail.
        *skipped += 1;
    }
    for record in records.into_iter().rev() {
        if matches_query(&record, query) {
            out.push(record);
            if out.len() >= limit {
                return true;
            }
        }
    }
    false
}

/// Bytes to parse for one physical line.
///
/// Blank separators are not corruption. Invalid UTF-8 stays intact so a bad
/// byte inside a value cannot be lossily repaired into a different record;
/// a complete value before that tail is recovered by [`records_on_line`].
fn query_line(line: &[u8]) -> Option<&[u8]> {
    let ascii_trimmed = line.trim_ascii_end();
    if ascii_trimmed.is_empty() {
        return None;
    }
    // Fast path: if the last byte is ASCII (e.g. `}` of a JSON object), there
    // is no trailing non-ASCII Unicode whitespace to strip, so skip a full
    // pre-pass UTF-8 validation and let `serde_json` validate UTF-8 once.
    if ascii_trimmed.last().is_some_and(|&byte| byte.is_ascii()) {
        return Some(ascii_trimmed);
    }
    match std::str::from_utf8(ascii_trimmed) {
        Ok(text) => {
            let trimmed = text.trim_end();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.as_bytes())
            }
        }
        Err(_) => Some(line),
    }
}

/// Complete records on one line, plus whether a corrupt tail (or a wholly
/// unparseable line) was present.
///
/// Values are in file order. Callers walk them newest-first. Parsing stops at
/// the first bad value, so invalid UTF-8 inside a record still rejects that
/// record instead of repairing it.
fn records_on_line(line: &[u8]) -> (Vec<RunRecord>, bool) {
    let mut records = Vec::new();
    let mut corrupt = false;
    for item in serde_json::Deserializer::from_slice(line).into_iter::<RunRecord>() {
        match item {
            Ok(record) => records.push(record),
            Err(_) => {
                corrupt = true;
                break;
            }
        }
    }
    if records.is_empty() {
        corrupt = true;
    }
    (records, corrupt)
}

/// Whether `record` passes every filter set on `query`. Unset fields match
/// anything. `owner` is matched exactly (owner is a scope, not a search term);
/// `since` and `until` are compared against `started_at` (both inclusive).
fn matches_query(record: &RunRecord, query: &RunQuery) -> bool {
    if let Some(owner) = &query.owner
        && record.owner != *owner
    {
        return false;
    }
    if let Some(provider) = &query.provider
        && record.target.provider != *provider
    {
        return false;
    }
    if let Some(status) = query.status
        && record.status != status
    {
        return false;
    }
    if let Some(since) = query.since
        && record.started_at < since
    {
        return false;
    }
    if let Some(until) = query.until
        && record.started_at > until
    {
        return false;
    }
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn matches_owner_exact() {
        // Owner is a scope, so matching is exact: case and spelling must agree.
        let rec = sample_record("local", "openai");
        assert!(matches_query(
            &rec,
            &RunQuery {
                owner: Some("local".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_query(
            &rec,
            &RunQuery {
                owner: Some("LOCAL".to_string()),
                ..Default::default()
            }
        ));
        assert!(!matches_query(
            &rec,
            &RunQuery {
                owner: Some("other".to_string()),
                ..Default::default()
            }
        ));
    }

    #[test]
    fn matches_provider_and_status() {
        let mut rec = sample_record("local", "openai");
        rec.status = vyane_core::RunStatus::Error;
        assert!(matches_query(
            &rec,
            &RunQuery {
                provider: Some(vyane_core::ProviderId::new("openai")),
                ..Default::default()
            }
        ));
        assert!(!matches_query(
            &rec,
            &RunQuery {
                provider: Some(vyane_core::ProviderId::new("anthropic")),
                ..Default::default()
            }
        ));
        assert!(matches_query(
            &rec,
            &RunQuery {
                status: Some(vyane_core::RunStatus::Error),
                ..Default::default()
            }
        ));
        assert!(!matches_query(
            &rec,
            &RunQuery {
                status: Some(vyane_core::RunStatus::Success),
                ..Default::default()
            }
        ));
    }

    #[test]
    fn chunked_reverse_scan_matches_across_chunk_sizes_utf8_and_corrupt_tails() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("chunked-edges.jsonl");

        let mut r0 = sample_record("local", "openai");
        r0.run_id = "r0-中文-🚀-utf8".into();
        r0.task_preview = Some("多字节字符边界测试🎉🔥".repeat(12));

        let mut r1 = sample_record("local", "anthropic");
        r1.run_id = "r1-crlf".into();

        let mut r2 = sample_record("local", "openai");
        r2.run_id = "r2-glued-first".into();

        let mut r3 = sample_record("local", "openai");
        r3.run_id = "r3-glued-second".into();

        let mut r4 = sample_record("local", "openai");
        r4.run_id = "r4-before-corrupt-tail".into();

        let mut raw = Vec::new();
        raw.extend_from_slice(&serde_json::to_vec(&r0).unwrap());
        raw.extend_from_slice(b"\n   \n");
        raw.extend_from_slice(&serde_json::to_vec(&r1).unwrap());
        raw.extend_from_slice(b"\r\nnot-valid-json\n");
        raw.extend_from_slice(&serde_json::to_vec(&r2).unwrap());
        raw.extend_from_slice(&serde_json::to_vec(&r3).unwrap());
        raw.push(b'\n');
        raw.extend_from_slice(&serde_json::to_vec(&r4).unwrap());
        raw.extend_from_slice(b"\xff\xfetorn-tail");
        std::fs::write(&path, &raw).unwrap();

        let expected_ids = vec![
            "r4-before-corrupt-tail",
            "r3-glued-second",
            "r2-glued-first",
            "r1-crlf",
            "r0-中文-🚀-utf8",
        ];

        // Exercise tiny prime chunk sizes that split inside multi-byte UTF-8
        // code points, inside CRLF, and across multiple chunks per line.
        for chunk_size in [1, 2, 3, 7, 13, 64, 512, REVERSE_READ_CHUNK_BYTES] {
            let (all, skipped) =
                JsonlLedger::query_blocking_with_chunk_size(&path, RunQuery::default(), chunk_size)
                    .unwrap();
            let got_ids: Vec<&str> = all.iter().map(|r| r.run_id.as_str()).collect();
            assert_eq!(got_ids, expected_ids, "mismatch at chunk_size={chunk_size}");
            assert_eq!(
                skipped, 2,
                "skipped count mismatch at chunk_size={chunk_size}"
            );
            assert_eq!(all[4].task_preview, r0.task_preview);

            let (top2, skipped_top2) = JsonlLedger::query_blocking_with_chunk_size(
                &path,
                RunQuery {
                    limit: Some(2),
                    ..Default::default()
                },
                chunk_size,
            )
            .unwrap();
            let got_top2: Vec<&str> = top2.iter().map(|r| r.run_id.as_str()).collect();
            assert_eq!(
                got_top2,
                vec!["r4-before-corrupt-tail", "r3-glued-second"],
                "limit=2 mismatch at chunk_size={chunk_size}"
            );
            assert_eq!(
                skipped_top2, 1,
                "limit=2 must stop before scanning earlier corrupt line at chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn chunked_reverse_scan_stops_before_reading_early_corrupt_prefix() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("early-stop.jsonl");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"corrupt-header-line\n");
        for i in 0..400 {
            let mut rec = sample_record("local", "openai");
            rec.run_id = format!("run-{i:04}");
            raw.extend_from_slice(&serde_json::to_vec(&rec).unwrap());
            raw.push(b'\n');
        }
        assert!(raw.len() > REVERSE_READ_CHUNK_BYTES);
        std::fs::write(&path, &raw).unwrap();

        let (recent, skipped) = JsonlLedger::query_blocking(
            &path,
            RunQuery {
                limit: Some(5),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(recent.len(), 5);
        assert_eq!(recent[0].run_id, "run-0399");
        assert_eq!(recent[4].run_id, "run-0395");
        assert_eq!(
            skipped, 0,
            "reading last 5 lines must not scan past the trailing chunk to the corrupt header"
        );
    }

    #[test]
    fn append_if_run_absent_writes_one_line_under_concurrent_callers() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("nested").join("ledger.jsonl");
        let mut earlier = sample_record("local", "openai");
        earlier.run_id = "already-recorded".into();
        assert!(
            JsonlLedger::new(&path)
                .append_if_run_absent_blocking(&earlier)
                .unwrap()
        );
        assert!(
            !JsonlLedger::new(&path)
                .append_if_run_absent_blocking(&earlier)
                .unwrap(),
            "a run already on the ledger must not be appended again"
        );

        let mut lost = sample_record("local", "openai");
        lost.run_id = "lost-run".into();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let appended: usize = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let barrier = std::sync::Arc::clone(&barrier);
                    let path = path.clone();
                    let lost = lost.clone();
                    scope.spawn(move || {
                        // Separate ledger values, as separate reconcilers use.
                        let ledger = JsonlLedger::new(path);
                        barrier.wait();
                        ledger.append_if_run_absent_blocking(&lost).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| usize::from(handle.join().unwrap()))
                .sum()
        });
        assert_eq!(appended, 1, "exactly one concurrent caller appends");
        let (records, skipped) = JsonlLedger::query_blocking(&path, RunQuery::default()).unwrap();
        assert_eq!(skipped, 0);
        let ids: Vec<&str> = records
            .iter()
            .map(|record| record.run_id.as_str())
            .collect();
        assert_eq!(ids, ["lost-run", "already-recorded"]);
    }

    /// Build a minimal record for filter unit tests.
    fn sample_record(owner: &str, provider: &str) -> RunRecord {
        use vyane_core::*;
        RunRecord {
            run_id: "r1".into(),
            owner: owner.into(),
            started_at: chrono::Utc::now(),
            finished_at: chrono::Utc::now(),
            task_digest: "d".into(),
            task_preview: None,
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            target: Target {
                provider: ProviderId::new(provider),
                protocol: Protocol::OpenaiChat,
                harness: None,
                model: ModelId::new("m"),
            },
            transport: AdapterTransport::DirectHttp,
            attempts: vec![],
            status: RunStatus::Success,
            usage: None,
            cost_usd: None,
            session_id: None,
            output_chars: None,
            error: None,
            effective_model: None,
            labels: Default::default(),
        }
    }
}
