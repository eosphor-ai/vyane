//! Owner-scoped JSONL audit logging for dispatch, security scan, and device
//! lifecycle events.
//!
//! Callers pass an explicit `audit_file` path — this module never derives a
//! home directory or default path on its own. The audit file is opened via
//! [`vyane_core::securefile::open_nofollow`] with mode `0o600`, so a symlink
//! or junction planted at the leaf is refused fail-closed. The first open is
//! `O_WRONLY | O_CREAT | O_APPEND`. When that handle cannot read the last
//! byte, the same append reopens with `O_RDWR | O_CREAT | O_APPEND` and still
//! writes at end of file. audit JSONL appends take an exclusive lock and
//! never glue onto a torn tail.
//!
//! The audit and sidecar handles stay open between appends in one process.
//! Each append re-checks, under the sidecar lock, that both handles are still
//! the regular files at their paths and reopens through `open_nofollow` when
//! they are not, so a replaced, removed or linked leaf is handled exactly as
//! a fresh open would handle it.
//!
//! The cross-process lock is an exclusive `fs4` lock on the sibling
//! `.<audit-file-name>.vyane-lock`. It is acquired after the in-process path
//! mutex and unlocked explicitly after the write. The audit file itself stays
//! unlocked: Windows `LockFileEx` is mandatory, and a locked
//! read looks like end of file to [`read_recent`] and [`count_recent`]. A
//! poisoned path mutex is recovered with `into_inner`. The production path
//! waits for both locks so a busy lock does not drop a line.
//!
//! `vyane-service` appends dispatch and security rows through this module and
//! uses [`count_recent`] when enforcing call-rate limits. All reads include
//! the current log and up to three retained 10 MiB generations.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use fs4::fs_std::FileExt;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;
use vyane_core::securefile::{OpenFlags, PRIVATE_FILE_MODE, SecureFileError, open_nofollow};

/// Maximum bytes per audit or diagnostic log generation.
pub const LOG_BYTES: u64 = 10 * 1024 * 1024;
/// Number of completed generations retained beside the current file.
pub const LOG_BACKUPS: usize = 3;

fn generation(path: &Path, n: usize) -> PathBuf {
    if n == 0 {
        return path.to_owned();
    }
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

/// Shift regular log generations under the caller's writer lock. A
/// directory or link in any slot is an error, never a rotation target.
pub fn rotate_log(path: &Path) -> io::Result<()> {
    let mut present = [false; LOG_BACKUPS + 1];
    for (i, exists) in present.iter_mut().enumerate() {
        match std::fs::symlink_metadata(generation(path, i)) {
            Ok(meta) if meta.file_type().is_file() => *exists = true,
            Ok(_) => return Err(io::Error::other("expected a regular log file")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    for n in (0..LOG_BACKUPS).rev() {
        if present[n] {
            std::fs::rename(generation(path, n), generation(path, n + 1))?;
        }
    }
    Ok(())
}

// Open newest first so a rotation cannot hide a generation between opens.
// Scan oldest first to preserve chronological order for read_recent.
fn retained_files(path: &Path) -> impl Iterator<Item = File> {
    (0..=LOG_BACKUPS)
        .filter_map(|n| {
            let file = open_nofollow(generation(path, n), OpenFlags::RDONLY, 0).ok()?;
            file.metadata().ok()?.is_file().then_some(file)
        })
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
}

/// Fallback owner identifier when an entry or caller omits `owner_user_id` or
/// passes only whitespace.
pub const DEFAULT_OWNER_USER_ID: &str = "legacy";

/// Fixed `event` tag written on [`SecurityAuditEvent`] rows.
pub const SECURITY_SCAN_EVENT: &str = "security_scan";

/// Maximum number of Unicode scalar values retained in
/// [`SecurityAuditEvent::task_summary`].
pub const MAX_SECURITY_TASK_SUMMARY_CHARS: usize = 100;

/// Errors returned when validating or appending audit records.
#[derive(Debug, Error)]
pub enum AuditError {
    /// A device audit event name fell outside the strict 5-variant allowlist.
    #[error("unknown device audit event: {0}")]
    UnknownDeviceEvent(String),

    /// JSON serialization of an audit record failed.
    #[error("failed to serialize audit record: {0}")]
    Serialize(#[from] serde_json::Error),

    /// Opening the audit file via [`open_nofollow`] failed (including symlink
    /// refusal).
    #[error("audit file open refused: {0}")]
    SecureFile(#[from] SecureFileError),

    /// Creating parent directories or writing audit bytes failed.
    #[error("audit storage I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Trim `owner_user_id` and fall back to [`DEFAULT_OWNER_USER_ID`] (`"legacy"`)
/// when missing or whitespace-only.
#[must_use]
pub fn normalize_owner_user_id(owner_user_id: Option<&str>) -> String {
    match owner_user_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                DEFAULT_OWNER_USER_ID.to_owned()
            } else {
                trimmed.to_owned()
            }
        }
        None => DEFAULT_OWNER_USER_ID.to_owned(),
    }
}

fn default_owner_user_id() -> String {
    DEFAULT_OWNER_USER_ID.to_owned()
}

fn deserialize_owner_user_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(normalize_owner_user_id(opt.as_deref()))
}

fn default_security_event_name() -> String {
    SECURITY_SCAN_EVENT.to_owned()
}

fn default_true() -> bool {
    true
}

fn default_security_action() -> String {
    "log".to_owned()
}

/// A single dispatch audit log entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub task_summary: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub duration_seconds: f64,
    #[serde(default)]
    pub caller: String,
    #[serde(default)]
    pub caller_platform: String,
    #[serde(default)]
    pub routed_from: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub sandbox: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
    #[serde(
        default = "default_owner_user_id",
        deserialize_with = "deserialize_owner_user_id"
    )]
    pub owner_user_id: String,
}

impl Default for AuditEntry {
    fn default() -> Self {
        Self {
            timestamp: String::new(),
            provider: String::new(),
            task_summary: String::new(),
            status: String::new(),
            duration_seconds: 0.0,
            caller: String::new(),
            caller_platform: String::new(),
            routed_from: String::new(),
            profile: String::new(),
            sandbox: String::new(),
            model: String::new(),
            session_id: String::new(),
            error: String::new(),
            extra: BTreeMap::new(),
            owner_user_id: DEFAULT_OWNER_USER_ID.to_owned(),
        }
    }
}

/// A single finding recorded inside a [`SecurityAuditEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityFindingRecord {
    pub category: String,
    pub pattern_name: String,
    pub severity: String,
    pub matched_text: String,
}

/// A security-scan audit row written to the audit JSONL file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAuditEvent {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default = "default_security_event_name")]
    pub event: String,
    #[serde(default = "default_true")]
    pub passed: bool,
    #[serde(default = "default_security_action")]
    pub action: String,
    #[serde(default)]
    pub task_summary: String,
    #[serde(default)]
    pub findings: Vec<SecurityFindingRecord>,
    #[serde(
        default = "default_owner_user_id",
        deserialize_with = "deserialize_owner_user_id"
    )]
    pub owner_user_id: String,
}

impl Default for SecurityAuditEvent {
    fn default() -> Self {
        Self {
            timestamp: String::new(),
            event: SECURITY_SCAN_EVENT.to_owned(),
            passed: true,
            action: "log".to_owned(),
            task_summary: String::new(),
            findings: Vec::new(),
            owner_user_id: DEFAULT_OWNER_USER_ID.to_owned(),
        }
    }
}

/// Strict 5-variant allowlist of device lifecycle audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeviceAuditEventKind {
    #[serde(rename = "device.paired")]
    Paired,
    #[serde(rename = "device.revoked")]
    Revoked,
    #[serde(rename = "device.rotated")]
    Rotated,
    #[serde(rename = "device.pair_failed")]
    PairFailed,
    #[serde(rename = "device.pair_rate_limited")]
    PairRateLimited,
}

impl DeviceAuditEventKind {
    /// Canonical wire spelling of this device audit event.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Paired => "device.paired",
            Self::Revoked => "device.revoked",
            Self::Rotated => "device.rotated",
            Self::PairFailed => "device.pair_failed",
            Self::PairRateLimited => "device.pair_rate_limited",
        }
    }
}

impl fmt::Display for DeviceAuditEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceAuditEventKind {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "device.paired" => Ok(Self::Paired),
            "device.revoked" => Ok(Self::Revoked),
            "device.rotated" => Ok(Self::Rotated),
            "device.pair_failed" => Ok(Self::PairFailed),
            "device.pair_rate_limited" => Ok(Self::PairRateLimited),
            other => Err(AuditError::UnknownDeviceEvent(other.to_owned())),
        }
    }
}

/// Fixed-metadata device audit row. Never carries request or credential
/// payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuditEvent {
    pub event: DeviceAuditEventKind,
    pub timestamp: String,
    pub device_id: String,
    pub owner_user_id: String,
    pub channel: String,
}

/// Aggregate summary statistics for an audit JSONL file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStats {
    pub total_entries: usize,
    pub file_size_bytes: u64,
    pub by_provider: BTreeMap<String, usize>,
    pub by_status: BTreeMap<String, usize>,
    pub audit_file: PathBuf,
}

/// Append a dispatch [`AuditEntry`] to `audit_file` with normalized
/// `owner_user_id`.
pub fn log_dispatch(audit_file: &Path, entry: &AuditEntry) -> Result<(), AuditError> {
    let mut normalized = entry.clone();
    normalized.owner_user_id = normalize_owner_user_id(Some(&normalized.owner_user_id));
    let line = serde_json::to_string(&normalized)?;
    append_jsonl_line(audit_file, &line)
}

/// Append a [`SecurityAuditEvent`] to `audit_file`.
///
/// Forces `event` to `"security_scan"`, fills `timestamp` with the current UTC
/// time when empty, truncates `task_summary` to at most 100 Unicode characters,
/// and normalizes `owner_user_id`.
pub fn log_security_event(audit_file: &Path, event: &SecurityAuditEvent) -> Result<(), AuditError> {
    let timestamp = if event.timestamp.trim().is_empty() {
        Utc::now().to_rfc3339()
    } else {
        event.timestamp.clone()
    };
    let normalized = SecurityAuditEvent {
        timestamp,
        event: SECURITY_SCAN_EVENT.to_owned(),
        passed: event.passed,
        action: event.action.clone(),
        task_summary: truncate_chars(&event.task_summary, MAX_SECURITY_TASK_SUMMARY_CHARS),
        findings: event.findings.clone(),
        owner_user_id: normalize_owner_user_id(Some(&event.owner_user_id)),
    };
    let line = serde_json::to_string(&normalized)?;
    append_jsonl_line(audit_file, &line)
}

/// Append a fixed-metadata device audit row for one of the 5 allowed
/// [`DeviceAuditEventKind`] values.
pub fn log_device_event(
    audit_file: &Path,
    kind: DeviceAuditEventKind,
    device_id: &str,
    owner_user_id: &str,
    channel: &str,
) -> Result<(), AuditError> {
    let row = DeviceAuditEvent {
        event: kind,
        timestamp: Utc::now().to_rfc3339(),
        device_id: device_id.to_owned(),
        owner_user_id: normalize_owner_user_id(Some(owner_user_id)),
        channel: channel.to_owned(),
    };
    let line = serde_json::to_string(&row)?;
    append_jsonl_line(audit_file, &line)
}

/// Validate a raw device event name against [`DeviceAuditEventKind`] and append
/// the fixed-metadata row, rejecting any unknown event name.
pub fn log_device_event_named(
    audit_file: &Path,
    event: &str,
    device_id: &str,
    owner_user_id: &str,
    channel: &str,
) -> Result<(), AuditError> {
    let kind = DeviceAuditEventKind::from_str(event)?;
    log_device_event(audit_file, kind, device_id, owner_user_id, channel)
}

/// Read audit entries whose ISO-8601 `timestamp` falls within the last `hours`
/// relative to `now` (inclusive of the cutoff boundary).
///
/// Naive ISO timestamps are interpreted as UTC. Malformed JSON lines,
/// non-object rows, and rows with missing or unparseable timestamps are
/// skipped silently. When `owner_user_id` is `Some` and non-empty after
/// trimming, only rows belonging to that normalized owner are returned. When
/// `dispatch_only` is `true`, only rows whose `event` field is absent, blank,
/// or `"dispatch"` are returned (excluding `security_scan` and `device.*`).
#[must_use]
pub fn read_recent(
    audit_file: &Path,
    now: DateTime<Utc>,
    hours: f64,
    owner_user_id: Option<&str>,
    dispatch_only: bool,
) -> Vec<AuditEntry> {
    let mut entries = Vec::new();
    if hours.is_nan() {
        return entries;
    }
    scan_recent(
        audit_file,
        now,
        &[hours],
        owner_user_id,
        dispatch_only,
        |_, entry| entries.push(entry),
    );
    entries
}

/// Count dispatch audit entries within the last `hours` relative to `now`
/// (equivalent to `read_recent(..., dispatch_only = true).len()`).
#[must_use]
pub fn count_recent(
    audit_file: &Path,
    now: DateTime<Utc>,
    hours: f64,
    owner_user_id: Option<&str>,
) -> usize {
    count_recent_windows(audit_file, now, &[hours], owner_user_id)[0]
}

/// [`count_recent`] for several windows in one read of the file.
///
/// Element `i` of the result equals `count_recent(audit_file, now, hours[i],
/// owner_user_id)`; a NaN window counts zero. Rate-limit admission asks for
/// the last hour and the last day on every dispatch. Each retained
/// generation is scanned once for both.
#[must_use]
pub fn count_recent_windows(
    audit_file: &Path,
    now: DateTime<Utc>,
    hours: &[f64],
    owner_user_id: Option<&str>,
) -> Vec<usize> {
    let mut counts = vec![0usize; hours.len()];
    let windows: Vec<f64> = hours
        .iter()
        .copied()
        .filter(|window| !window.is_nan())
        .collect();
    if windows.is_empty() {
        return counts;
    }
    let mut matched = vec![0usize; windows.len()];
    scan_recent(
        audit_file,
        now,
        &windows,
        owner_user_id,
        true,
        |inside, _| {
            for (slot, hit) in matched.iter_mut().zip(inside) {
                *slot += usize::from(*hit);
            }
        },
    );
    let mut matched = matched.into_iter();
    for (count, window) in counts.iter_mut().zip(hours) {
        if !window.is_nan() {
            *count = matched.next().unwrap_or(0);
        }
    }
    counts
}

/// The fields `read_recent` filters on, borrowed from one line.
///
/// Decoding only these (the rest is syntax-checked and skipped) avoids
/// building a full JSON tree for rows that fall outside every window. Any
/// line this cannot decode exactly (not an object, a duplicated or
/// non-string field, an escaped string) goes through the full tree path, so
/// both paths select the same rows.
#[derive(Deserialize)]
struct AuditLinePeek<'a> {
    #[serde(borrow, default)]
    owner_user_id: Option<&'a str>,
    #[serde(borrow, default)]
    event: Option<&'a str>,
    #[serde(borrow, default)]
    timestamp: Option<&'a str>,
}

/// Owner, dispatch flag, and timestamp of one audit line, decided the way
/// `read_recent` always has.
struct LineFilter {
    owner: String,
    dispatch: bool,
    epoch: Option<f64>,
}

impl LineFilter {
    fn from_peek(peek: &AuditLinePeek<'_>) -> Self {
        Self {
            owner: normalize_owner_user_id(peek.owner_user_id),
            dispatch: peek.event.is_none_or(|event| {
                let trimmed = event.trim();
                trimmed.is_empty() || trimmed == "dispatch"
            }),
            epoch: timestamp_epoch(peek.timestamp),
        }
    }

    fn from_object(obj: &serde_json::Map<String, Value>) -> Self {
        Self {
            owner: entry_owner_user_id(obj),
            dispatch: is_dispatch_entry(obj),
            epoch: timestamp_epoch(obj.get("timestamp").and_then(Value::as_str)),
        }
    }
}

fn timestamp_epoch(timestamp: Option<&str>) -> Option<f64> {
    let timestamp = timestamp.filter(|stamp| !stamp.is_empty())?;
    parse_iso_timestamp(timestamp).map(datetime_to_epoch_secs)
}

/// Walk `audit_file` once and call `on_entry` for every row that passes the
/// owner and dispatch filters, falls inside at least one window, and decodes
/// as an [`AuditEntry`]. `inside[i]` tells whether the row is inside
/// `hours[i]`. No window may be NaN.
fn scan_recent(
    audit_file: &Path,
    now: DateTime<Utc>,
    hours: &[f64],
    owner_user_id: Option<&str>,
    dispatch_only: bool,
    mut on_entry: impl FnMut(&[bool], AuditEntry),
) {
    let now_epoch = datetime_to_epoch_secs(now);
    let cutoffs: Vec<f64> = hours
        .iter()
        .map(|window| now_epoch - (window * 3600.0))
        .collect();
    let owner_filter = normalize_owner_filter(owner_user_id);
    let mut inside = vec![false; cutoffs.len()];

    for file in retained_files(audit_file) {
        let mut reader = BufReader::new(file);
        let mut raw_line = Vec::new();
        loop {
            raw_line.clear();
            let Ok(n) = reader.read_until(b'\n', &mut raw_line) else {
                break;
            };
            if n == 0 {
                break;
            }
            let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                continue;
            };
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            let peeked = if trimmed.starts_with('{') {
                serde_json::from_str::<AuditLinePeek<'_>>(trimmed).ok()
            } else {
                None
            };
            // `value` is decoded at most once per line: here when the peek could
            // not decide, or below only for a row inside a window.
            let mut value = None;
            let filter = match peeked {
                Some(peek) => LineFilter::from_peek(&peek),
                None => {
                    let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let Some(obj) = parsed.as_object() else {
                        continue;
                    };
                    let filter = LineFilter::from_object(obj);
                    value = Some(parsed);
                    filter
                }
            };
            if let Some(ref wanted) = owner_filter
                && filter.owner != *wanted
            {
                continue;
            }
            if dispatch_only && !filter.dispatch {
                continue;
            }
            let Some(epoch) = filter.epoch else {
                continue;
            };
            let mut any = false;
            for (hit, cutoff) in inside.iter_mut().zip(&cutoffs) {
                *hit = epoch >= *cutoff;
                any |= *hit;
            }
            if !any {
                continue;
            }
            let value = match value {
                Some(value) => value,
                None => match serde_json::from_str::<Value>(trimmed) {
                    Ok(value) => value,
                    Err(_) => continue,
                },
            };
            if let Ok(entry) = serde_json::from_value::<AuditEntry>(value) {
                on_entry(&inside, entry);
            }
        }
    }
}

/// Compute aggregate counts and byte size from `audit_file`, optionally scoped
/// to one `owner_user_id`.
///
/// When `owner_user_id` is non-empty after trimming, `file_size_bytes` is the
/// sum of UTF-8 byte lengths of matching raw lines (including line endings);
/// otherwise it is the combined length of all retained files. Malformed lines are skipped
/// silently.
#[must_use]
pub fn get_audit_stats(audit_file: &Path, owner_user_id: Option<&str>) -> AuditStats {
    let mut stats = AuditStats {
        total_entries: 0,
        file_size_bytes: 0,
        by_provider: BTreeMap::new(),
        by_status: BTreeMap::new(),
        audit_file: audit_file.to_path_buf(),
    };

    let owner_filter = normalize_owner_filter(owner_user_id);
    let mut scoped_bytes: u64 = 0;
    let mut full_size: u64 = 0;
    for file in retained_files(audit_file) {
        full_size = full_size.saturating_add(file.metadata().map(|m| m.len()).unwrap_or(0));
        let mut reader = BufReader::new(file);
        let mut raw_line = Vec::new();
        loop {
            raw_line.clear();
            let Ok(n) = reader.read_until(b'\n', &mut raw_line) else {
                break;
            };
            if n == 0 {
                break;
            }
            let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                continue;
            };
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let Some(obj) = value.as_object() else {
                continue;
            };
            if let Some(ref wanted) = owner_filter
                && entry_owner_user_id(obj) != *wanted
            {
                continue;
            }
            stats.total_entries += 1;
            if owner_filter.is_some() {
                scoped_bytes = scoped_bytes.saturating_add(raw_line.len() as u64);
            }
            let provider = obj
                .get("provider")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            *stats.by_provider.entry(provider.to_owned()).or_insert(0) += 1;
            let status = obj
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            *stats.by_status.entry(status.to_owned()).or_insert(0) += 1;
        }
    }
    stats.file_size_bytes = if owner_filter.is_some() {
        scoped_bytes
    } else {
        full_size
    };
    stats
}

// ── Internal helpers ─────────────────────────────────────────────────────────

fn append_jsonl_line(audit_file: &Path, line: &str) -> Result<(), AuditError> {
    // Production waits. A busy lock must not drop an audit line.
    let lock = process_lock(audit_file);
    let mut cached = lock_process(&lock);
    let result = write_audit_line(audit_file, line, &mut cached);
    if result.is_err() {
        *cached = None;
    }
    result
}

/// Non-blocking append used only to prove same-process contention.
/// [`append_jsonl_line`] waits, so a busy lock does not drop a line.
#[cfg(test)]
fn try_append_jsonl_line(audit_file: &Path, line: &str) -> Result<(), TryAppendError> {
    let lock = process_lock(audit_file);
    let mut cached = match lock.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::WouldBlock) => return Err(TryAppendError::Busy),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
    };
    let result = write_audit_line(audit_file, line, &mut cached);
    if result.is_err() {
        *cached = None;
    }
    result.map_err(TryAppendError::Audit)
}

#[cfg(test)]
#[derive(Debug)]
enum TryAppendError {
    Busy,
    Audit(AuditError),
}

/// Sidecar and data handles one audit path reuses across appends.
///
/// Closing a handle that wrote data is the expensive step on hosts whose
/// file-system filters scan a file when its writer closes it. Both handles
/// were opened with [`open_nofollow`]. Every append re-checks, after taking
/// the sidecar lock, that each handle is still the regular file at its path
/// (a link now at the leaf never matches), and reopens through
/// [`open_nofollow`] otherwise, so a planted link is still refused.
#[derive(Debug)]
struct AuditAppender {
    sidecar: File,
    data: File,
    /// False for a write-only handle that could not read a later tail byte;
    /// such a handle is dropped after its one append.
    reusable: bool,
}

type AuditSlot = Mutex<Option<AuditAppender>>;

/// Audit paths whose idle handles stay cached. Busy entries are never evicted.
const MAX_CACHED_AUDIT_FILES: usize = 16;

/// How many times an append reopens a sidecar that another process replaced
/// between the open and the lock before it gives up.
const IDENTITY_ATTEMPTS: usize = 3;

/// In-process mutexes keyed by audit path. The file lock covers other
/// processes; this one stops two threads here from interleaving a torn-tail
/// repair, and it guards that path's cached handles. A poisoned mutex is
/// recovered with `into_inner` so a panicked writer does not stick later
/// audit lines.
fn process_lock(path: &Path) -> Arc<AuditSlot> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<AuditSlot>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = match locks.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let key = lock_key(path);
    if let Some(existing) = map.get(&key) {
        return Arc::clone(existing);
    }
    if map.len() >= MAX_CACHED_AUDIT_FILES {
        // Only the map holds an idle slot, so dropping it closes its handles
        // and no caller can still be waiting on that mutex.
        map.retain(|_, slot| Arc::strong_count(slot) > 1);
    }
    let created = Arc::new(Mutex::new(None));
    map.insert(key, Arc::clone(&created));
    created
}

fn lock_key(path: &Path) -> PathBuf {
    let mut key = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                key.pop();
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                key.push(component.as_os_str());
            }
        }
    }
    if key.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        key
    }
}

fn lock_process(lock: &AuditSlot) -> MutexGuard<'_, Option<AuditAppender>> {
    match lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// audit JSONL appends take an exclusive lock and never glue onto a torn tail.
///
/// Caller holds the in-process path mutex and passes that path's cached
/// handles. This function locks the sibling file, confirms both handles
/// still name the sidecar and audit paths, writes the audit line, and
/// unlocks explicitly: Windows does not define when a lock is released if
/// the only step is closing the handle.
fn write_audit_line(
    audit_file: &Path,
    line: &str,
    cached: &mut Option<AuditAppender>,
) -> Result<(), AuditError> {
    let sidecar_path = sidecar_lock_path(audit_file);
    for _attempt in 0..IDENTITY_ATTEMPTS {
        let appender = match cached {
            Some(appender) => appender,
            None => {
                if let Some(parent) = audit_file.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let sidecar = open_append_lock(audit_file)?;
                let (data, reusable) = open_data_for_append(audit_file)?;
                cached.insert(AuditAppender {
                    sidecar,
                    data,
                    reusable,
                })
            }
        };
        lock_append_handle(&appender.sidecar)?;
        let held = HeldSidecar(&appender.sidecar);
        if !crate::live_file::same_file_nofollow(&appender.sidecar, &sidecar_path)? {
            // Replaced or removed while cached: its lock excludes no one.
            held.release()?;
            *cached = None;
            continue;
        }
        if !crate::live_file::same_file_nofollow(&appender.data, audit_file)? {
            (appender.data, appender.reusable) = open_data_for_append(audit_file)?;
            if !crate::live_file::same_file_nofollow(&appender.data, audit_file)? {
                held.release()?;
                *cached = None;
                continue;
            }
        }
        let bytes = line.len() as u64 + 1;
        if bytes > LOG_BYTES {
            return Err(AuditError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit record exceeds log size limit",
            )));
        }
        let len = appender.data.metadata()?.len();
        if len.saturating_add(bytes) > LOG_BYTES
            || (len.saturating_add(bytes) == LOG_BYTES
                && !ends_at_line_boundary(&mut appender.data)?)
        {
            rotate_log(audit_file)?;
            (appender.data, appender.reusable) = open_data_for_append(audit_file)?;
            if !crate::live_file::same_file_nofollow(&appender.data, audit_file)? {
                held.release()?;
                *cached = None;
                continue;
            }
        }
        let write_result = write_one_record(&mut appender.data, line);
        let unlock_result = held.release();
        if !appender.reusable {
            *cached = None;
        }
        write_result?;
        unlock_result?;
        return Ok(());
    }
    Err(AuditError::Io(io::Error::other(
        "audit lock file changed while appending",
    )))
}

/// Unlocks the sidecar on every exit, including `?` and panic.
struct HeldSidecar<'a>(&'a File);

impl HeldSidecar<'_> {
    fn release(self) -> io::Result<()> {
        let result = FileExt::unlock(self.0);
        std::mem::forget(self);
        result
    }
}

impl Drop for HeldSidecar<'_> {
    fn drop(&mut self) {
        let _ = FileExt::unlock(self.0);
    }
}

fn write_one_record(file: &mut File, line: &str) -> Result<(), AuditError> {
    let mut payload = Vec::with_capacity(line.len() + 2);
    // A crash mid-line leaves a tail with no newline. Start a fresh line so
    // this record is not glued onto that torn tail.
    if !ends_at_line_boundary(file)? {
        payload.push(b'\n');
    }
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    // `O_APPEND` already forces EOF. Seeking here also covers a handle whose
    // cursor still sits on the previous tail byte after the boundary read.
    file.seek(SeekFrom::End(0))?;
    file.write_all(&payload)?;
    file.flush()?;
    Ok(())
}

/// Exclusive lock file beside `audit_file`: `.<file-name>.vyane-lock`.
///
/// This is the path [`write_audit_line`] locks. Locking the audit bytes
/// instead makes a Windows read return no rows.
fn sidecar_lock_path(audit_file: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(audit_file.file_name().unwrap_or(OsStr::new("audit")));
    name.push(".vyane-lock");
    match audit_file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn open_append_lock(audit_file: &Path) -> Result<File, AuditError> {
    let flags = OpenFlags::RDWR | OpenFlags::CREAT;
    Ok(open_nofollow(
        sidecar_lock_path(audit_file),
        flags,
        PRIVATE_FILE_MODE,
    )?)
}

/// Open the audit file for appends, returning whether the handle can read
/// the tail byte and so can be kept for later appends.
///
/// The cached writer needs a handle that can read the last byte on every
/// later append, so it asks for `RDWR|CREAT|APPEND` first. When that open
/// fails, the original sequence below runs unchanged, so its result and error
/// are exactly those of an uncached append.
fn open_data_for_append(path: &Path) -> Result<(File, bool), AuditError> {
    let readable = OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::APPEND;
    if let Ok(file) = open_nofollow(path, readable, PRIVATE_FILE_MODE) {
        return Ok((file, true));
    }
    let primary = OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::APPEND;
    let mut file = open_nofollow(path, primary, PRIVATE_FILE_MODE)?;
    if tail_is_readable(&mut file) {
        // Readable only while the file is empty: never reuse it.
        return Ok((file, false));
    }
    // Windows `WRONLY|APPEND` is `FILE_APPEND_DATA` without read access, so
    // the tail read fails. `RDWR|APPEND` keeps append writes (no
    // `FILE_WRITE_DATA`) and can read the last byte. Unix `O_WRONLY` cannot
    // read the tail either, so it uses the same reopen. Neither open locks
    // the audit file.
    drop(file);
    let fallback = OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::APPEND;
    Ok((open_nofollow(path, fallback, PRIVATE_FILE_MODE)?, true))
}

fn lock_append_handle(file: &File) -> io::Result<()> {
    match file.try_lock_exclusive() {
        Ok(true) => Ok(()),
        // The handle can lock; someone else holds it. Wait, so the line is kept.
        Ok(false) => file.lock_exclusive(),
        Err(err) => Err(err),
    }
}

fn tail_is_readable(file: &mut File) -> bool {
    match file.metadata() {
        Ok(metadata) if metadata.len() == 0 => true,
        Ok(_) => read_last_byte(file).is_ok(),
        Err(_) => false,
    }
}

fn ends_at_line_boundary(file: &mut File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    Ok(read_last_byte(file)? == b'\n')
}

fn read_last_byte(file: &mut File) -> io::Result<u8> {
    file.seek(SeekFrom::End(-1))?;
    let mut byte = [0_u8; 1];
    file.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn normalize_owner_filter(owner_user_id: Option<&str>) -> Option<String> {
    let raw = owner_user_id?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn entry_owner_user_id(obj: &serde_json::Map<String, Value>) -> String {
    let raw = obj.get("owner_user_id").and_then(Value::as_str);
    normalize_owner_user_id(raw)
}

fn is_dispatch_entry(obj: &serde_json::Map<String, Value>) -> bool {
    match obj.get("event") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            trimmed.is_empty() || trimmed == "dispatch"
        }
        Some(_) => false,
    }
}

fn datetime_to_epoch_secs(dt: DateTime<Utc>) -> f64 {
    dt.timestamp() as f64 + f64::from(dt.timestamp_subsec_nanos()) * 1e-9
}

/// Parse an ISO-8601 timestamp string into UTC, treating naive timestamps as
/// UTC to match Python `datetime.fromisoformat`.
fn parse_iso_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%d %H:%M%:z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(naive.and_utc());
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return date.and_hms_opt(0, 0, 0).map(|naive| naive.and_utc());
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn audit_queries_include_retained_generations_in_order_and_respect_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let now = Utc::now();
        let stamp = now.to_rfc3339();
        for i in 0..5 {
            if i != 0 {
                rotate_log(&path).unwrap();
            }
            log_dispatch(
                &path,
                &AuditEntry {
                    timestamp: stamp.clone(),
                    owner_user_id: if i == 2 { "other" } else { "local" }.to_owned(),
                    task_summary: format!("dispatch-{i}"),
                    ..AuditEntry::default()
                },
            )
            .unwrap();
        }
        assert_eq!(count_recent_windows(&path, now, &[1., 24.], None), [4, 4]);
        assert_eq!(count_recent(&path, now, 1., Some("local")), 3);
        assert_eq!(get_audit_stats(&path, Some("other")).total_entries, 1);
        assert_eq!(
            read_recent(&path, now, 1., Some("local"), true)
                .iter()
                .map(|row| row.task_summary.as_str())
                .collect::<Vec<_>>(),
            ["dispatch-1", "dispatch-3", "dispatch-4"]
        );
    }

    #[test]
    fn rotation_refuses_an_unexpected_slot_before_moving_any_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, b"active").unwrap();
        std::fs::write(generation(&path, 1), b"previous").unwrap();
        std::fs::create_dir(generation(&path, 2)).unwrap();
        assert!(rotate_log(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"active");
        assert_eq!(std::fs::read(generation(&path, 1)).unwrap(), b"previous");
        assert!(generation(&path, 2).is_dir());
    }

    #[test]
    fn write_path_audit_rotation_keeps_records_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        append_jsonl_line(&path, r#"{"n":1}"#).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(10 * 1024 * 1024)
            .unwrap();
        append_jsonl_line(&path, r#"{"n":2}"#).unwrap();
        assert!(dir.path().join("audit.jsonl.1").is_file());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"n\":2}\n");
    }

    use chrono::TimeZone;

    use super::*;

    #[test]
    fn owner_normalization_trims_and_falls_back_to_legacy() {
        assert_eq!(normalize_owner_user_id(None), "legacy");
        assert_eq!(normalize_owner_user_id(Some("")), "legacy");
        assert_eq!(normalize_owner_user_id(Some("   \t\n ")), "legacy");
        assert_eq!(normalize_owner_user_id(Some("  owner-a  ")), "owner-a");
    }

    #[test]
    fn parse_iso_timestamp_handles_utc_offsets_and_naive_utc() {
        let expected = Utc.with_ymd_and_hms(2026, 3, 7, 12, 0, 0).unwrap();
        assert_eq!(parse_iso_timestamp("2026-03-07T12:00:00Z"), Some(expected));
        assert_eq!(
            parse_iso_timestamp("2026-03-07T12:00:00+00:00"),
            Some(expected)
        );
        assert_eq!(
            parse_iso_timestamp("2026-03-07T20:00:00+08:00"),
            Some(expected)
        );
        assert_eq!(parse_iso_timestamp("2026-03-07T12:00:00"), Some(expected));
        assert_eq!(parse_iso_timestamp("2026-03-07 12:00:00"), Some(expected));
        assert_eq!(
            parse_iso_timestamp("2026-03-07"),
            Some(Utc.with_ymd_and_hms(2026, 3, 7, 0, 0, 0).unwrap())
        );
        assert_eq!(parse_iso_timestamp(""), None);
        assert_eq!(parse_iso_timestamp("not-a-date"), None);
    }

    #[test]
    fn truncate_chars_handles_multibyte_utf8_without_panicking() {
        let cjk = "中".repeat(150);
        let truncated = truncate_chars(&cjk, MAX_SECURITY_TASK_SUMMARY_CHARS);
        assert_eq!(truncated.chars().count(), 100);
        assert_eq!(truncated, "中".repeat(100));
    }

    #[test]
    fn device_event_kind_enforces_strict_five_variant_allowlist() {
        let allowed = [
            ("device.paired", DeviceAuditEventKind::Paired),
            ("device.revoked", DeviceAuditEventKind::Revoked),
            ("device.rotated", DeviceAuditEventKind::Rotated),
            ("device.pair_failed", DeviceAuditEventKind::PairFailed),
            (
                "device.pair_rate_limited",
                DeviceAuditEventKind::PairRateLimited,
            ),
        ];
        for (wire, kind) in allowed {
            assert_eq!(DeviceAuditEventKind::from_str(wire).unwrap(), kind);
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.to_string(), wire);
            let encoded = serde_json::to_string(&kind).unwrap();
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: DeviceAuditEventKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, kind);
        }

        for bad in [
            "",
            "device.unknown",
            "device.PAIRED",
            "security_scan",
            "dispatch",
        ] {
            assert!(matches!(
                DeviceAuditEventKind::from_str(bad),
                Err(AuditError::UnknownDeviceEvent(_))
            ));
            assert!(serde_json::from_str::<DeviceAuditEventKind>(&format!("\"{bad}\"")).is_err());
        }
    }

    #[test]
    fn try_append_is_busy_while_the_process_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        let lock = process_lock(&audit_file);
        let _guard = match lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let err = try_append_jsonl_line(&audit_file, "{}").unwrap_err();
        assert!(matches!(err, TryAppendError::Busy));
    }

    #[test]
    fn try_append_writes_when_the_process_lock_is_free() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        try_append_jsonl_line(&audit_file, r#"{"owner_user_id":"free"}"#).unwrap();
        let raw = std::fs::read(&audit_file).unwrap();
        let mut expected = br#"{"owner_user_id":"free"}"#.to_vec();
        expected.push(b'\n');
        assert_eq!(raw, expected);
    }

    #[test]
    fn try_append_directory_error_does_not_echo_fixture_text() {
        let dir = tempfile::tempdir().unwrap();
        let err = try_append_jsonl_line(dir.path(), "token=secret").unwrap_err();
        match err {
            TryAppendError::Audit(inner) => {
                assert!(matches!(inner, AuditError::SecureFile(_)));
                assert!(!inner.to_string().contains("token=secret"));
                assert!(!format!("{inner:?}").contains("token=secret"));
            }
            TryAppendError::Busy => panic!("process lock was free"),
        }
    }

    /// The full-tree scan `read_recent` used before the borrowed peek; the
    /// fast path must select exactly the same rows.
    fn read_recent_reference(
        audit_file: &Path,
        now: DateTime<Utc>,
        hours: f64,
        owner_user_id: Option<&str>,
        dispatch_only: bool,
    ) -> Vec<AuditEntry> {
        let mut entries = Vec::new();
        if hours.is_nan() {
            return entries;
        }
        let Ok(raw) = std::fs::read(audit_file) else {
            return entries;
        };
        let cutoff = datetime_to_epoch_secs(now) - (hours * 3600.0);
        let owner_filter = normalize_owner_filter(owner_user_id);
        for raw_line in raw.split_inclusive(|byte| *byte == b'\n') {
            let Ok(line_str) = std::str::from_utf8(raw_line) else {
                continue;
            };
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let Some(obj) = value.as_object() else {
                continue;
            };
            if let Some(ref wanted) = owner_filter
                && entry_owner_user_id(obj) != *wanted
            {
                continue;
            }
            if dispatch_only && !is_dispatch_entry(obj) {
                continue;
            }
            let Some(ts_str) = obj.get("timestamp").and_then(Value::as_str) else {
                continue;
            };
            if ts_str.is_empty() {
                continue;
            }
            let Some(dt) = parse_iso_timestamp(ts_str) else {
                continue;
            };
            if datetime_to_epoch_secs(dt) >= cutoff
                && let Ok(entry) = serde_json::from_value::<AuditEntry>(value)
            {
                entries.push(entry);
            }
        }
        entries
    }

    #[test]
    fn peek_scan_selects_the_same_rows_as_the_full_tree_scan() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        let now = Utc::now();
        let recent = (now - chrono::TimeDelta::minutes(30)).to_rfc3339();
        let today = (now - chrono::TimeDelta::hours(5)).to_rfc3339();
        let old = (now - chrono::TimeDelta::days(3)).to_rfc3339();
        let naive = (now - chrono::TimeDelta::minutes(10))
            .naive_utc()
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        let lines = [
            format!(r#"{{"timestamp":"{recent}","owner_user_id":"o1","provider":"a"}}"#),
            format!(r#"{{"timestamp":"{today}","owner_user_id":"o1","provider":"b"}}"#),
            format!(r#"{{"timestamp":"{old}","owner_user_id":"o1","provider":"c"}}"#),
            format!(r#"{{"timestamp":"{naive}","owner_user_id":" o1 ","provider":"d"}}"#),
            // Escaped string: the borrowed peek cannot decode it.
            format!(r#"{{"timestamp":"{recent}","owner_user_id":"o1","provider":"e"}}"#),
            // Duplicate keys: the tree keeps the last value.
            format!(
                r#"{{"timestamp":"{old}","timestamp":"{recent}","owner_user_id":"o1","provider":"f"}}"#
            ),
            format!(r#"{{"owner_user_id":"o2","owner_user_id":"o1","timestamp":"{recent}"}}"#),
            // Non-string filter fields.
            format!(r#"{{"timestamp":"{recent}","owner_user_id":7,"provider":"g"}}"#),
            format!(r#"{{"timestamp":"{recent}","event":5,"owner_user_id":"o1"}}"#),
            format!(r#"{{"timestamp":"{recent}","event":null,"owner_user_id":"o1"}}"#),
            format!(r#"{{"timestamp":"{recent}","event":" dispatch ","owner_user_id":"o1"}}"#),
            format!(r#"{{"timestamp":"{recent}","event":"security_scan","owner_user_id":"o1"}}"#),
            r#"{"timestamp":17,"owner_user_id":"o1"}"#.to_owned(),
            r#"{"timestamp":"","owner_user_id":"o1"}"#.to_owned(),
            r#"{"timestamp":"not a time","owner_user_id":"o1"}"#.to_owned(),
            // Valid filter fields but not a valid AuditEntry.
            format!(r#"{{"timestamp":"{recent}","owner_user_id":"o1","provider":3}}"#),
            // Arrays, scalars, garbage, and surrounding Unicode whitespace.
            format!(r#"["{recent}","o1"]"#),
            "42".to_owned(),
            "{not json".to_owned(),
            format!(
                "\u{a0}{{\"timestamp\":\"{recent}\",\"owner_user_id\":\"o1\",\"provider\":\"h\"}}\u{a0}"
            ),
            format!(r#"{{"timestamp":"{recent}","provider":"legacy-owner"}}"#),
            format!(r#"{{"timestamp":"{recent}","owner_user_id":"o1","extra":{{"k":[1,2]}}}}"#),
        ];
        let mut raw = lines.join("\n").into_bytes();
        raw.extend_from_slice(b"\n\xff\xfe\n");
        std::fs::write(&audit_file, raw).unwrap();

        for owner in [Some("o1"), Some("legacy"), Some("  "), None] {
            for dispatch_only in [true, false] {
                for hours in [1.0, 24.0, 100.0, 0.0, -1.0, f64::NAN, f64::INFINITY] {
                    assert_eq!(
                        read_recent(&audit_file, now, hours, owner, dispatch_only),
                        read_recent_reference(&audit_file, now, hours, owner, dispatch_only),
                        "owner={owner:?} dispatch_only={dispatch_only} hours={hours}"
                    );
                }
            }
            let windows = [1.0, f64::NAN, 24.0, 100.0];
            let expected: Vec<usize> = windows
                .iter()
                .map(|hours| read_recent_reference(&audit_file, now, *hours, owner, true).len())
                .collect();
            assert_eq!(
                count_recent_windows(&audit_file, now, &windows, owner),
                expected
            );
        }
    }

    fn cached_data_identity(audit_file: &Path) -> Option<File> {
        let lock = process_lock(audit_file);
        let cached = lock_process(&lock);
        cached
            .as_ref()
            .map(|appender| appender.data.try_clone().unwrap())
    }

    /// Regression bound for the cached audit appender: later appends keep
    /// writing through the handle the first append opened.
    #[test]
    fn repeated_appends_reuse_the_cached_audit_handle() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        let first = cached_data_identity(&audit_file).expect("first append caches its handle");
        for _ in 0..20 {
            log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        }
        let later = cached_data_identity(&audit_file).expect("handle still cached");
        let lock = process_lock(&audit_file);
        let cached = lock_process(&lock);
        let appender = cached.as_ref().unwrap();
        // The cached handle is the same open file the first append created,
        // and it is still the file at the path.
        assert!(crate::live_file::same_file_nofollow(&first, &audit_file).unwrap());
        assert!(crate::live_file::same_file_nofollow(&later, &audit_file).unwrap());
        assert!(crate::live_file::same_file_nofollow(&appender.data, &audit_file).unwrap());
        drop(cached);
        let rows = std::fs::read_to_string(&audit_file).unwrap();
        assert_eq!(rows.lines().count(), 21);
    }

    #[test]
    fn cached_audit_append_follows_removed_and_torn_files() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        std::fs::remove_file(&audit_file).unwrap();
        log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&audit_file)
                .unwrap()
                .lines()
                .count(),
            1
        );
        std::fs::write(&audit_file, b"torn").unwrap();
        log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        let rows = std::fs::read_to_string(&audit_file).unwrap();
        let rows: Vec<&str> = rows.lines().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], "torn");
    }

    /// A link planted at the leaf after the handle was cached is refused,
    /// exactly as the first open would refuse it.
    #[test]
    fn cached_audit_append_refuses_a_later_symlink_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        let target = dir.path().join("target.jsonl");
        std::fs::write(&target, "").unwrap();
        log_dispatch(&audit_file, &AuditEntry::default()).unwrap();
        std::fs::remove_file(&audit_file).unwrap();
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&target, &audit_file).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&target, &audit_file).is_ok();
        if !created {
            // Hosts without symlink privilege cover leaf refusal through the
            // uncached open tests; say so instead of passing silently.
            eprintln!(
                "SKIPPED cached_audit_append_refuses_a_later_symlink_leaf: \
                 this host cannot create file symlinks"
            );
            return;
        }
        let err = log_dispatch(&audit_file, &AuditEntry::default()).unwrap_err();
        assert!(matches!(err, AuditError::SecureFile(_)));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "");
    }

    #[test]
    fn count_recent_stays_at_five_while_append_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let audit_file = dir.path().join("audit.jsonl");
        let now = Utc::now();
        let stamp = now.to_rfc3339();
        for index in 0..5 {
            log_dispatch(
                &audit_file,
                &AuditEntry {
                    timestamp: stamp.clone(),
                    owner_user_id: "o1".to_owned(),
                    provider: "codex".to_owned(),
                    task_summary: format!("row-{index}"),
                    ..AuditEntry::default()
                },
            )
            .unwrap();
        }

        // Same locks as a production append: path mutex, then the sibling
        // lock file. Readers must still see the five rows already on disk.
        let process = process_lock(&audit_file);
        let _process_guard = lock_process(&process);
        let sidecar = open_append_lock(&audit_file).unwrap();
        lock_append_handle(&sidecar).unwrap();

        let counted = count_recent(&audit_file, now, 1.0, Some("o1"));
        let recent = read_recent(&audit_file, now, 1.0, Some("o1"), true);
        assert_eq!(counted, 5, "count_recent dropped to {counted}");
        assert_eq!(recent.len(), 5);
        assert!(recent.iter().all(|row| row.owner_user_id == "o1"));

        FileExt::unlock(&sidecar).unwrap();
    }
}
