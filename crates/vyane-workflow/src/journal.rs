use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use vyane_core::{OpenFlags, PRIVATE_FILE_MODE, make_private_fd, open_nofollow, text::sha256_hex};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::{Uuid, Variant};

use crate::error::{WorkflowError, WorkflowResult};
use crate::model::{Workflow, WorkflowRunStatus};
use crate::plan::WorkflowPlan;
use crate::worktree::JournalWorktree;

const RUN_ID_EXPECTATION: &str = "a canonical lowercase hyphenated UUIDv7";

/// Stable identity for one workflow run and its journal.
///
/// Values can only be constructed from canonical lowercase hyphenated UUIDv7
/// strings. Keeping the inner string private makes it safe to use as a journal
/// filename component.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct WorkflowRunId(String);

impl WorkflowRunId {
    pub fn generate() -> Self {
        Self(Uuid::now_v7().hyphenated().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkflowRunId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl AsRef<str> for WorkflowRunId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for WorkflowRunId {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl FromStr for WorkflowRunId {
    type Err = WorkflowRunIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let parsed = Uuid::parse_str(value).map_err(|_| WorkflowRunIdError {
            value: value.to_string(),
        })?;
        let canonical = parsed.hyphenated().to_string();
        if parsed.get_version_num() != 7
            || parsed.get_variant() != Variant::RFC4122
            || canonical != value
        {
            return Err(WorkflowRunIdError {
                value: value.to_string(),
            });
        }
        Ok(Self(canonical))
    }
}

impl TryFrom<String> for WorkflowRunId {
    type Error = WorkflowRunIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<&str> for WorkflowRunId {
    type Error = WorkflowRunIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl<'de> Deserialize<'de> for WorkflowRunId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunIdError {
    value: String,
}

impl fmt::Display for WorkflowRunIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid workflow run ID `{}`: expected {RUN_ID_EXPECTATION}",
            self.value
        )
    }
}

impl std::error::Error for WorkflowRunIdError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalStepStatus {
    Pending,
    Running,
    Success,
    Failed,
    Skipped,
    Cancelled,
}

impl JournalStepStatus {
    /// Stable snake_case token matching the serde rename for this step status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JournalStepStatus::Success
                | JournalStepStatus::Failed
                | JournalStepStatus::Skipped
                | JournalStepStatus::Cancelled
        )
    }
}

impl std::fmt::Display for JournalStepStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalTargetOutput {
    pub target: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalStep {
    pub status: JournalStepStatus,
    #[serde(default)]
    pub run_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<JournalTargetOutput>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Worktrees created for this step's isolated targets, in creation order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worktrees: Vec<JournalWorktree>,
}

impl JournalStep {
    pub fn pending() -> Self {
        Self {
            status: JournalStepStatus::Pending,
            run_ids: Vec::new(),
            output: None,
            outputs: None,
            error: None,
            worktrees: Vec::new(),
        }
    }

    /// Reset a non-successful step for another attempt.
    ///
    /// Worktree entries that may still hold work on disk are retained, and an
    /// unsettled (`active`) entry left by a crash becomes `kept`: nothing is
    /// ever removed automatically on resume. Removed entries are dropped.
    pub fn reset_for_rerun(&mut self) {
        if self.status == JournalStepStatus::Success {
            return;
        }
        let mut worktrees = std::mem::take(&mut self.worktrees);
        worktrees.retain(JournalWorktree::may_hold_work);
        for worktree in &mut worktrees {
            worktree.keep_if_active();
        }
        *self = JournalStep::pending();
        self.worktrees = worktrees;
    }

    /// Attempt number for the next isolated execution of this step.
    #[must_use]
    pub fn next_worktree_attempt(&self) -> u32 {
        self.worktrees
            .iter()
            .map(|worktree| worktree.attempt.saturating_add(1))
            .max()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowJournal {
    pub wf_run_id: WorkflowRunId,
    pub workflow_name: String,
    pub file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<WorkflowReplayProvenance>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub status: WorkflowRunStatus,
    pub steps: BTreeMap<String, JournalStep>,
}

/// Body-free lineage describing a new-run replay from one prior journal.
///
/// `reused_steps_sha256` is a drift checksum over copied journal data, not an
/// authenticity or external-provenance proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowReplayProvenance {
    pub source_wf_run_id: WorkflowRunId,
    pub source_plan_sha256: String,
    pub reused_steps_sha256: String,
    pub reused_step_ids: Vec<String>,
}

impl WorkflowJournal {
    pub fn new(wf: &Workflow, vars: BTreeMap<String, String>) -> Self {
        Self::new_with_id(WorkflowRunId::generate(), wf, vars)
    }

    pub fn new_with_id(
        wf_run_id: WorkflowRunId,
        wf: &Workflow,
        vars: BTreeMap<String, String>,
    ) -> Self {
        let now = Utc::now();
        let steps = wf
            .steps
            .iter()
            .map(|step| (step.id.clone(), JournalStep::pending()))
            .collect();
        Self {
            wf_run_id,
            workflow_name: wf.name.clone(),
            file_sha256: wf.file_sha256.clone(),
            plan_sha256: wf.compile_plan().ok().map(|plan| plan.plan_sha256),
            replay: None,
            vars,
            started_at: now,
            updated_at: now,
            status: WorkflowRunStatus::Running,
            steps,
        }
    }

    pub fn new_with_plan(
        wf_run_id: WorkflowRunId,
        plan: &WorkflowPlan,
        vars: BTreeMap<String, String>,
    ) -> Self {
        let now = Utc::now();
        let steps = plan
            .steps
            .iter()
            .map(|step| (step.id.clone(), JournalStep::pending()))
            .collect();
        Self {
            wf_run_id,
            workflow_name: plan.name.clone(),
            file_sha256: plan.source_sha256.clone(),
            plan_sha256: Some(plan.plan_sha256.clone()),
            replay: None,
            vars,
            started_at: now,
            updated_at: now,
            status: WorkflowRunStatus::Running,
            steps,
        }
    }

    pub fn counts(&self) -> WorkflowStepCounts {
        let mut counts = WorkflowStepCounts::default();
        for step in self.steps.values() {
            match step.status {
                JournalStepStatus::Pending => counts.pending += 1,
                JournalStepStatus::Running => counts.running += 1,
                JournalStepStatus::Success => counts.success += 1,
                JournalStepStatus::Failed => counts.failed += 1,
                JournalStepStatus::Skipped => counts.skipped += 1,
                JournalStepStatus::Cancelled => counts.cancelled += 1,
            }
        }
        counts
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkflowStepCounts {
    pub pending: usize,
    pub running: usize,
    pub success: usize,
    pub failed: usize,
    pub skipped: usize,
    pub cancelled: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowJournalSummary {
    pub id: WorkflowRunId,
    pub name: String,
    pub status: WorkflowRunStatus,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub steps: WorkflowStepCounts,
}

impl From<&WorkflowJournal> for WorkflowJournalSummary {
    fn from(journal: &WorkflowJournal) -> Self {
        Self {
            id: journal.wf_run_id.clone(),
            name: journal.workflow_name.clone(),
            status: journal.status,
            started_at: journal.started_at,
            updated_at: journal.updated_at,
            steps: journal.counts(),
        }
    }
}

/// Maximum UTF-8 bytes of answer text projected into a public workflow view.
pub const WORKFLOW_VIEW_OUTPUT_MAX_BYTES: usize = 64 * 1024;

/// Allowlisted success-answer projection for lifecycle views (MCP / daemon).
///
/// Never carries paths, prompts, variables, ownership, step ids, target names,
/// or raw step errors. Empty when the journal is not a completed success or has
/// no projectable single-target answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkflowViewOutputProjection {
    pub output: Option<String>,
    pub output_omitted: bool,
}

/// Select one bounded answer from a completed journal for public lifecycle
/// views.
///
/// Selection rules:
/// - only `WorkflowRunStatus::Completed` journals project;
/// - only successful single-target steps with non-empty `output` are candidates;
/// - fan-out steps (`outputs: Some(...)`) are ignored in this package;
/// - when several candidates exist, the lexicographically last step id wins
///   (`BTreeMap` order);
/// - bodies larger than [`WORKFLOW_VIEW_OUTPUT_MAX_BYTES`] set `output_omitted`
///   and drop the body (no silent prefix).
#[must_use]
pub fn project_workflow_view_output(journal: &WorkflowJournal) -> WorkflowViewOutputProjection {
    if journal.status != WorkflowRunStatus::Completed {
        return WorkflowViewOutputProjection::default();
    }

    // BTreeMap iteration is sorted by step id; the last match is deterministic.
    let mut selected: Option<&str> = None;
    for step in journal.steps.values() {
        if step.status != JournalStepStatus::Success {
            continue;
        }
        if step.outputs.is_some() {
            continue;
        }
        if let Some(output) = step.output.as_deref()
            && !output.is_empty()
        {
            selected = Some(output);
        }
    }

    let Some(body) = selected else {
        return WorkflowViewOutputProjection::default();
    };
    if body.len() > WORKFLOW_VIEW_OUTPUT_MAX_BYTES {
        return WorkflowViewOutputProjection {
            output: None,
            output_omitted: true,
        };
    }
    WorkflowViewOutputProjection {
        output: Some(body.to_string()),
        output_omitted: false,
    }
}

pub fn journal_path(journal_dir: &Path, wf_run_id: &WorkflowRunId) -> PathBuf {
    journal_dir.join(format!("{wf_run_id}.json"))
}

/// The live execution claim is not stored in the journal: journal replacement
/// must not replace the locked inode. Leave the empty sidecar in place after
/// releasing the non-inheritable file descriptor.
pub(crate) struct ExecutionLock(File);

impl Drop for ExecutionLock {
    fn drop(&mut self) {
        let _ = fs4::fs_std::FileExt::unlock(&self.0);
    }
}

pub(crate) fn try_lock_execution(
    journal_dir: &Path,
    wf_run_id: &WorkflowRunId,
) -> WorkflowResult<ExecutionLock> {
    let path = journal_dir.join(format!(".{wf_run_id}.execution.lock"));
    let io_error = |source| WorkflowError::WriteJournal {
        path: path.clone(),
        source,
    };
    secure_journal_directory(journal_dir).map_err(io_error)?;
    let file = open_nofollow(&path, OpenFlags::RDWR | OpenFlags::CREAT, PRIVATE_FILE_MODE)
        .map_err(|error| io_error(std::io::Error::other(error)))?;
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(io_error(std::io::Error::other(
            "workflow execution lock is not a regular file",
        )));
    }
    if !fs4::fs_std::FileExt::try_lock_exclusive(&file).map_err(io_error)? {
        return Err(io_error(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "workflow run is already executing",
        )));
    }
    make_private_fd(&file, PRIVATE_FILE_MODE)
        .map_err(|error| io_error(std::io::Error::other(error)))?;
    Ok(ExecutionLock(file))
}

pub(crate) fn read_journal_for_execution(
    journal_dir: &Path,
    wf_run_id: &str,
) -> WorkflowResult<(ExecutionLock, WorkflowJournal)> {
    let wf_run_id = parse_run_id(wf_run_id)?;
    let path = journal_path(journal_dir, &wf_run_id);
    // Preserve a side-effect-free miss. Read the journal only under the lock
    // so a concurrent caller cannot act on a stale snapshot.
    std::fs::symlink_metadata(&path).map_err(|source| WorkflowError::ReadJournal {
        path: path.clone(),
        source,
    })?;
    let lock = try_lock_execution(journal_dir, &wf_run_id)?;
    let journal = read_journal_at_path(&path, &wf_run_id)?;
    Ok((lock, journal))
}

pub fn write_journal_atomic(
    journal_dir: &Path,
    journal: &mut WorkflowJournal,
) -> WorkflowResult<()> {
    write_journal(journal_dir, journal, JournalPublish::Replace)
}

pub fn write_journal_create_atomic(
    journal_dir: &Path,
    journal: &mut WorkflowJournal,
) -> WorkflowResult<()> {
    write_journal(journal_dir, journal, JournalPublish::CreateOnly)
}

#[derive(Clone, Copy)]
enum JournalPublish {
    CreateOnly,
    Replace,
}

// Keep small answers inline for compatibility. Large answers are immutable
// siblings, published and synced before the journal can reference them.
// Neither a step id nor a path from JSON is used as a filename.
const INLINE_OUTPUT_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
struct StoredJournal<T> {
    #[serde(flatten)]
    journal: T,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    output_refs: BTreeMap<String, String>,
}

fn artifact_path(dir: &Path, run: &WorkflowRunId, digest: &str) -> PathBuf {
    dir.join(format!("{run}.{digest}.output"))
}

fn output_is_large(step: &JournalStep) -> bool {
    let single = step.output.as_ref().map_or(0, String::len);
    let fanout = step
        .outputs
        .iter()
        .flatten()
        .map(|item| item.target.len() + item.output.as_ref().map_or(0, String::len) + 32)
        .sum::<usize>();
    single + fanout >= INLINE_OUTPUT_BYTES
}

fn store_output(dir: &Path, run: &WorkflowRunId, bytes: &[u8]) -> std::io::Result<String> {
    let digest = sha256_hex(bytes);
    let path = artifact_path(dir, run, &digest);
    if !path.try_exists()? {
        let (mut file, temp) = open_unique_temp(dir, run)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        match temp.publish_new(&path) {
            Ok(()) => return Ok(digest),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
    }
    // A competing create-only publisher can have won. Never overwrite its
    // file or adopt a symlink, directory or truncated object.
    let file = open_nofollow(&path, OpenFlags::RDONLY, 0).map_err(std::io::Error::other)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != bytes.len() as u64 {
        return Err(std::io::Error::other("invalid workflow output artifact"));
    }
    Ok(digest)
}

fn journal_bytes(dir: &Path, journal: &mut WorkflowJournal) -> std::io::Result<Vec<u8>> {
    let mut output_refs = BTreeMap::new();
    for (id, step) in &journal.steps {
        if output_is_large(step) {
            let bytes = serde_json::to_vec(&(&step.output, &step.outputs))?;
            output_refs.insert(id.clone(), store_output(dir, &journal.wf_run_id, &bytes)?);
        }
    }
    if !output_refs.is_empty() {
        sync_journal_directory(dir)?;
    }
    // Move large values out only for metadata serialization. Restore them
    // even on an encoding error so callers can retry the same journal.
    let mut bodies = Vec::with_capacity(output_refs.len());
    for (id, step) in &mut journal.steps {
        if output_refs.contains_key(id) {
            bodies.push((id.clone(), step.output.take(), step.outputs.take()));
        }
    }
    let bytes = serde_json::to_vec_pretty(&StoredJournal {
        journal: &*journal,
        output_refs,
    });
    for (id, output, outputs) in bodies {
        if let Some(step) = journal.steps.get_mut(&id) {
            step.output = output;
            step.outputs = outputs;
        }
    }
    Ok(bytes?)
}

fn restore_output(
    dir: &Path,
    run: &WorkflowRunId,
    step: &mut JournalStep,
    digest: &str,
) -> std::io::Result<()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || step.output.is_some()
        || step.outputs.is_some()
    {
        return Err(std::io::Error::other("invalid workflow output reference"));
    }
    let mut file = open_nofollow(artifact_path(dir, run, digest), OpenFlags::RDONLY, 0)
        .map_err(std::io::Error::other)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("invalid workflow output file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if sha256_hex(&bytes) != digest {
        return Err(std::io::Error::other("workflow output digest mismatch"));
    }
    (step.output, step.outputs) = serde_json::from_slice(&bytes)?;
    Ok(())
}

fn write_journal(
    journal_dir: &Path,
    journal: &mut WorkflowJournal,
    publish: JournalPublish,
) -> WorkflowResult<()> {
    secure_journal_directory(journal_dir).map_err(|source| WorkflowError::WriteJournal {
        path: journal_dir.to_path_buf(),
        source,
    })?;
    journal.updated_at = Utc::now();
    let path = journal_path(journal_dir, &journal.wf_run_id);
    // Avoid publishing unused artifacts on a retry of a completed create.
    // The hard link below still arbitrates concurrent first publishers.
    if matches!(publish, JournalPublish::CreateOnly) && std::fs::symlink_metadata(&path).is_ok() {
        return Err(WorkflowError::JournalAlreadyExists {
            path,
            wf_run_id: journal.wf_run_id.to_string(),
        });
    }
    let bytes =
        journal_bytes(journal_dir, journal).map_err(|source| WorkflowError::WriteJournal {
            path: path.clone(),
            source,
        })?;

    let (mut file, temp) = open_unique_temp(journal_dir, &journal.wf_run_id).map_err(|source| {
        WorkflowError::WriteJournal {
            path: journal_dir.to_path_buf(),
            source,
        }
    })?;
    let tmp_path = temp.path().to_path_buf();
    let write_result = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    write_result.map_err(|source| WorkflowError::WriteJournal {
        path: tmp_path,
        source,
    })?;
    match publish {
        JournalPublish::CreateOnly => {
            temp.publish_new(&path).map_err(|source| {
                if source.kind() == std::io::ErrorKind::AlreadyExists {
                    WorkflowError::JournalAlreadyExists {
                        path: path.clone(),
                        wf_run_id: journal.wf_run_id.to_string(),
                    }
                } else {
                    WorkflowError::WriteJournal {
                        path: path.clone(),
                        source,
                    }
                }
            })?;
        }
        JournalPublish::Replace => {
            temp.replace(&path)
                .map_err(|source| WorkflowError::WriteJournal {
                    path: path.clone(),
                    source,
                })?;
        }
    }
    sync_journal_directory(journal_dir).map_err(|source| WorkflowError::WriteJournal {
        path: journal_dir.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn secure_journal_directory(journal_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(journal_dir)?;
    #[cfg(unix)]
    std::fs::set_permissions(journal_dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn sync_journal_directory(journal_dir: &Path) -> std::io::Result<()> {
    File::open(journal_dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_journal_directory(_journal_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

fn open_unique_temp(
    journal_dir: &Path,
    wf_run_id: &WorkflowRunId,
) -> std::io::Result<(File, TempPath)> {
    for _ in 0..16 {
        let path = journal_dir.join(format!(".{wf_run_id}.{}.tmp", Uuid::now_v7()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);

        match options.open(&path) {
            Ok(file) => {
                let temp = TempPath::new(path);
                #[cfg(windows)]
                vyane_core::make_private_fd(&file, vyane_core::PRIVATE_FILE_MODE)
                    .map_err(std::io::Error::other)?;
                #[cfg(unix)]
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                return Ok((file, temp));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique workflow journal temporary file",
    ))
}

struct TempPath {
    path: PathBuf,
    committed: bool,
}

impl TempPath {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Atomically replace the metadata, allowing bounded transient scanner holds.
    fn replace(mut self, destination: &Path) -> std::io::Result<()> {
        rename_retrying_transient_holds(self.path(), destination)?;
        self.committed = true;
        Ok(())
    }

    fn publish_new(mut self, destination: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        retry_share_conflicts(self.path(), || std::fs::hard_link(self.path(), destination))?;
        #[cfg(not(windows))]
        std::fs::hard_link(self.path(), destination)?;
        // The hard link is the atomic, create-only commit point. Failure to
        // unlink the private temporary name must not turn a known-successful
        // publication into an ambiguous error that a caller might retry. Drop
        // makes one more best-effort unlink attempt when the first one fails.
        if std::fs::remove_file(self.path()).is_ok() {
            self.committed = true;
        }
        Ok(())
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(windows))]
fn rename_retrying_transient_holds(source: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::rename(source, destination)
}

// Only transient Windows holds are retryable. Keep the rename atomic,
// including when a scanner holds the old name longer than one second.
#[cfg(windows)]
fn retry_share_conflicts(
    source: &Path,
    mut op: impl FnMut() -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::time::Duration;
    for ms in [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000, 1000] {
        match op() {
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 33))
                    && std::fs::symlink_metadata(source).is_ok() =>
            {
                std::thread::sleep(Duration::from_millis(ms));
            }
            result => return result,
        }
    }
    op()
}

#[cfg(windows)]
fn rename_retrying_transient_holds(source: &Path, destination: &Path) -> std::io::Result<()> {
    retry_share_conflicts(source, || {
        match std::fs::rename(source, destination) {
            // Keep the classic replace fallback for read-only destinations.
            Err(e)
                if e.raw_os_error() == Some(5)
                    && std::fs::symlink_metadata(destination)
                        .is_ok_and(|m| m.is_file() && m.permissions().readonly()) =>
            {
                vyane_core::replace(source, destination).map_err(|error| match error {
                    vyane_core::SecureFileError::Io { source, .. } => source,
                    other => std::io::Error::other(other),
                })
            }
            result => result,
        }
    })
}

fn parse_run_id(value: &str) -> WorkflowResult<WorkflowRunId> {
    value
        .parse()
        .map_err(|_: WorkflowRunIdError| WorkflowError::InvalidRunId {
            value: value.to_string(),
        })
}

fn read_journal_for_id(
    journal_dir: &Path,
    wf_run_id: &WorkflowRunId,
) -> WorkflowResult<WorkflowJournal> {
    let path = journal_path(journal_dir, wf_run_id);
    read_journal_at_path(&path, wf_run_id)
}

fn read_journal_at_path(path: &Path, wf_run_id: &WorkflowRunId) -> WorkflowResult<WorkflowJournal> {
    let bytes = std::fs::read(path).map_err(|source| WorkflowError::ReadJournal {
        path: path.to_path_buf(),
        source,
    })?;
    let StoredJournal {
        mut journal,
        output_refs,
    }: StoredJournal<WorkflowJournal> =
        serde_json::from_slice(&bytes).map_err(|source| WorkflowError::ParseJournal {
            path: path.to_path_buf(),
            source,
        })?;
    if &journal.wf_run_id != wf_run_id {
        return Err(WorkflowError::JournalIdMismatch {
            path: path.to_path_buf(),
            requested: wf_run_id.to_string(),
            actual: journal.wf_run_id.to_string(),
        });
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    for (id, digest) in output_refs {
        journal
            .steps
            .get_mut(&id)
            .ok_or_else(|| std::io::Error::other("unknown workflow output step"))
            .and_then(|step| restore_output(dir, wf_run_id, step, &digest))
            .map_err(|source| WorkflowError::ReadJournal {
                path: path.to_owned(),
                source,
            })?;
    }
    Ok(journal)
}

pub fn read_journal(journal_dir: &Path, wf_run_id: &str) -> WorkflowResult<WorkflowJournal> {
    let wf_run_id = parse_run_id(wf_run_id)?;
    read_journal_for_id(journal_dir, &wf_run_id)
}

fn run_id_from_journal_filename(path: &Path) -> WorkflowResult<WorkflowRunId> {
    let value = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".json"))
        .ok_or_else(|| WorkflowError::InvalidJournalFileName {
            path: path.to_path_buf(),
        })?;
    value.parse().map_err(
        |_: WorkflowRunIdError| WorkflowError::InvalidJournalFileName {
            path: path.to_path_buf(),
        },
    )
}

pub fn list_journals(journal_dir: &Path) -> WorkflowResult<Vec<WorkflowJournalSummary>> {
    let entries = match std::fs::read_dir(journal_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(WorkflowError::ReadJournal {
                path: journal_dir.to_path_buf(),
                source,
            });
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| WorkflowError::ReadJournal {
            path: journal_dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let wf_run_id = run_id_from_journal_filename(&path)?;
        let journal = read_journal_at_path(&path, &wf_run_id)?;
        out.push(WorkflowJournalSummary::from(&journal));
    }
    out.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn legacy_inline_journals_upgrade_without_losing_the_last_successful_step() {
        let dir = TempDir::new().unwrap();
        let mut j = journal(ID_A);
        let body = "legacy".repeat(2000);
        j.steps.insert("step".into(), success_step(Some(&body)));
        let path = journal_path(dir.path(), &j.wf_run_id);
        let old = serde_json::to_vec_pretty(&j).unwrap();
        std::fs::write(&path, &old).unwrap();
        let mut loaded = read_journal(dir.path(), ID_A).unwrap();
        assert_eq!(loaded.steps["step"].output.as_ref(), Some(&body));
        assert!(matches!(
            write_journal_create_atomic(dir.path(), &mut loaded),
            Err(WorkflowError::JournalAlreadyExists { .. })
        ));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        let step = &loaded.steps["step"];
        let digest = sha256_hex(&serde_json::to_vec(&(&step.output, &step.outputs)).unwrap());
        let artifact = artifact_path(dir.path(), &j.wf_run_id, &digest);
        std::fs::create_dir(&artifact).unwrap();
        assert!(write_journal_atomic(dir.path(), &mut loaded).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), old);
        assert_eq!(loaded.steps["step"].output.as_ref(), Some(&body));
        std::fs::remove_dir(&artifact).unwrap();
        write_journal_atomic(dir.path(), &mut loaded).unwrap();
        assert_eq!(
            read_journal(dir.path(), ID_A).unwrap().steps["step"]
                .output
                .as_ref(),
            Some(&body)
        );
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(metadata["output_refs"]["step"], digest);
        metadata["output_refs"]["step"] = "../not-a-reference".into();
        std::fs::write(&path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        assert!(read_journal(dir.path(), ID_A).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn non_sharing_errors_do_not_retry_or_hide_the_failure() {
        let dir = TempDir::new().unwrap();
        let mut attempts = 0;
        let error = retry_share_conflicts(dir.path(), || {
            attempts += 1;
            Err(std::io::Error::from_raw_os_error(112))
        })
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(error.raw_os_error(), Some(112));
    }

    #[test]
    fn write_path_large_outputs_are_immutable_and_checked_on_resume() {
        let dir = TempDir::new().unwrap();
        let mut j = journal(ID_A);
        let body = "answer".repeat(20_000);
        let mut step = success_step(Some(&body));
        step.outputs = Some(vec![JournalTargetOutput {
            target: "t".into(),
            ok: true,
            output: Some(body.clone()),
        }]);
        j.steps.insert("../step".into(), step);
        write_journal_create_atomic(dir.path(), &mut j).unwrap();
        let path = journal_path(dir.path(), &j.wf_run_id);
        let first = std::fs::read(&path).unwrap();
        assert!(first.len() < 2048);
        let saved = read_journal(dir.path(), ID_A).unwrap();
        assert_eq!(saved.steps["../step"].output.as_ref(), Some(&body));
        assert_eq!(
            saved.steps["../step"].outputs.as_ref().unwrap()[0]
                .output
                .as_ref(),
            Some(&body)
        );
        let artifact = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p != &path)
            .unwrap();
        let handle = OpenOptions::new().write(true).open(&artifact).unwrap();
        let stamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        handle.set_modified(stamp).unwrap();
        write_journal_atomic(dir.path(), &mut j).unwrap();
        assert_eq!(artifact.metadata().unwrap().modified().unwrap(), stamp);
        j.steps.get_mut("../step").unwrap().output = Some("changed".repeat(20_000));
        write_journal_atomic(dir.path(), &mut j).unwrap();
        // A crash before metadata publication leaves the old reference usable.
        std::fs::write(&path, first).unwrap();
        assert_eq!(
            read_journal(dir.path(), ID_A).unwrap().steps["../step"]
                .output
                .as_ref(),
            Some(&body)
        );
        let mut corrupted = std::fs::read(&artifact).unwrap();
        corrupted[3] ^= 1;
        std::fs::write(&artifact, corrupted).unwrap();
        assert!(read_journal(dir.path(), ID_A).is_err());
        std::fs::write(&artifact, b"{}").unwrap();
        assert!(read_journal(dir.path(), ID_A).is_err());
        std::fs::remove_file(&artifact).unwrap();
        assert!(read_journal(dir.path(), ID_A).is_err());
    }

    use super::*;
    use tempfile::TempDir;

    const ID_A: &str = "01890f3e-7b7c-7cc2-98d2-3f9a2b6c7d8e";
    const ID_B: &str = "01890f3e-7b7d-7cc2-98d2-3f9a2b6c7d8e";

    fn workflow() -> Workflow {
        Workflow {
            name: "journal-test".to_string(),
            description: None,
            max_concurrency: 1,
            steps: Vec::new(),
            file_path: PathBuf::from("workflow.toml"),
            legacy_file_sha256: None,
            file_sha256: "test-hash".to_string(),
        }
    }

    fn journal(id: &str) -> WorkflowJournal {
        WorkflowJournal::new_with_id(id.parse().unwrap(), &workflow(), BTreeMap::new())
    }

    fn completed_journal_with_steps(steps: BTreeMap<String, JournalStep>) -> WorkflowJournal {
        let mut journal = journal(ID_A);
        journal.status = WorkflowRunStatus::Completed;
        journal.steps = steps;
        journal
    }

    fn success_step(output: Option<&str>) -> JournalStep {
        JournalStep {
            status: JournalStepStatus::Success,
            run_ids: vec!["run-1".into()],
            output: output.map(str::to_string),
            outputs: None,
            error: None,
            worktrees: Vec::new(),
        }
    }

    #[test]
    fn project_workflow_view_output_selects_single_step_and_last_id() {
        let mut steps = BTreeMap::new();
        steps.insert("a".into(), success_step(Some("first")));
        steps.insert("z".into(), success_step(Some("last")));
        let projection = project_workflow_view_output(&completed_journal_with_steps(steps));
        assert_eq!(projection.output.as_deref(), Some("last"));
        assert!(!projection.output_omitted);

        let mut single = BTreeMap::new();
        single.insert("only".into(), success_step(Some("OK")));
        let projection = project_workflow_view_output(&completed_journal_with_steps(single));
        assert_eq!(projection.output.as_deref(), Some("OK"));
    }

    #[test]
    fn project_workflow_view_output_ignores_non_completed_fanout_and_errors() {
        let mut running = journal(ID_A);
        running.status = WorkflowRunStatus::Running;
        let mut steps = BTreeMap::new();
        steps.insert("only".into(), success_step(Some("secret-answer")));
        running.steps = steps;
        assert_eq!(
            project_workflow_view_output(&running),
            WorkflowViewOutputProjection::default()
        );

        let mut fan = BTreeMap::new();
        fan.insert(
            "fan".into(),
            JournalStep {
                status: JournalStepStatus::Success,
                run_ids: vec!["r1".into()],
                output: None,
                outputs: Some(vec![JournalTargetOutput {
                    target: "a".into(),
                    ok: true,
                    output: Some("fan-answer".into()),
                }]),
                error: Some("/private/path boom".into()),
                worktrees: Vec::new(),
            },
        );
        let projection = project_workflow_view_output(&completed_journal_with_steps(fan));
        assert_eq!(projection, WorkflowViewOutputProjection::default());
    }

    #[test]
    fn project_workflow_view_output_omits_oversized_bodies() {
        let oversized = "x".repeat(WORKFLOW_VIEW_OUTPUT_MAX_BYTES + 1);
        let mut steps = BTreeMap::new();
        steps.insert("only".into(), success_step(Some(&oversized)));
        let projection = project_workflow_view_output(&completed_journal_with_steps(steps));
        assert!(projection.output.is_none());
        assert!(projection.output_omitted);
    }

    #[test]
    fn workflow_run_id_accepts_only_canonical_uuid_v7() {
        let id: WorkflowRunId = ID_A.parse().unwrap();
        assert_eq!(id.as_str(), ID_A);
        let generated = WorkflowRunId::generate();
        assert_eq!(
            generated.as_str().parse::<WorkflowRunId>().unwrap(),
            generated
        );

        for invalid in [
            "../../outside",
            "550e8400-e29b-41d4-a716-446655440000",
            "01890F3E-7B7C-7CC2-98D2-3F9A2B6C7D8E",
            "01890f3e7b7c7cc298d23f9a2b6c7d8e",
            "01890f3e-7b7c-7cc2-78d2-3f9a2b6c7d8e",
        ] {
            assert!(invalid.parse::<WorkflowRunId>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn workflow_run_id_deserialization_revalidates_the_value() {
        let valid: WorkflowRunId = serde_json::from_str(&format!("\"{ID_A}\"")).unwrap();
        assert_eq!(valid.as_str(), ID_A);

        let invalid =
            serde_json::from_str::<WorkflowRunId>("\"01890F3E-7B7C-7CC2-98D2-3F9A2B6C7D8E\"");
        assert!(invalid.is_err());
    }

    #[test]
    fn read_rejects_traversal_and_noncanonical_ids_before_path_access() {
        let dir = TempDir::new().unwrap();
        for invalid in [
            "../outside",
            "550e8400-e29b-41d4-a716-446655440000",
            "01890F3E-7B7C-7CC2-98D2-3F9A2B6C7D8E",
        ] {
            let error = read_journal(dir.path(), invalid).unwrap_err();
            assert!(matches!(error, WorkflowError::InvalidRunId { .. }));
        }
    }

    #[test]
    fn read_rejects_a_valid_journal_stored_under_a_different_id() {
        let dir = TempDir::new().unwrap();
        let requested: WorkflowRunId = ID_A.parse().unwrap();
        let stored = journal(ID_B);
        std::fs::write(
            journal_path(dir.path(), &requested),
            serde_json::to_vec_pretty(&stored).unwrap(),
        )
        .unwrap();

        let error = read_journal(dir.path(), requested.as_str()).unwrap_err();
        assert!(matches!(
            error,
            WorkflowError::JournalIdMismatch {
                requested: ref expected,
                actual: ref found,
                ..
            } if expected == ID_A && found == ID_B
        ));

        let list_error = list_journals(dir.path()).unwrap_err();
        assert!(matches!(
            list_error,
            WorkflowError::JournalIdMismatch {
                requested: ref expected,
                actual: ref found,
                ..
            } if expected == ID_A && found == ID_B
        ));
    }

    #[test]
    fn list_rejects_a_noncanonical_journal_filename() {
        let dir = TempDir::new().unwrap();
        let stored = journal(ID_A);
        let path = dir.path().join("01890F3E-7B7C-7CC2-98D2-3F9A2B6C7D8E.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&stored).unwrap()).unwrap();

        let error = list_journals(dir.path()).unwrap_err();
        assert!(matches!(
            error,
            WorkflowError::InvalidJournalFileName { path: ref invalid } if invalid == &path
        ));
    }

    #[test]
    fn create_only_publish_never_overwrites_an_existing_journal() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut first = journal(ID_A);
        first.workflow_name = "first".to_string();
        write_journal_create_atomic(&journal_dir, &mut first).unwrap();
        let path = journal_path(&journal_dir, &first.wf_run_id);
        let before = std::fs::read(&path).unwrap();

        let mut second = journal(ID_A);
        second.workflow_name = "second".to_string();
        let error = write_journal_create_atomic(&journal_dir, &mut second).unwrap_err();
        assert!(matches!(
            error,
            WorkflowError::JournalAlreadyExists {
                wf_run_id: ref id,
                path: ref existing,
            } if id == ID_A && existing == &path
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!std::fs::read_dir(&journal_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));

        write_journal_atomic(&journal_dir, &mut second).unwrap();
        assert_eq!(
            read_journal(&journal_dir, ID_A).unwrap().workflow_name,
            "second"
        );
    }

    #[test]
    fn concurrent_create_only_publish_has_exactly_one_winner() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut first = journal(ID_A);
        first.workflow_name = "first".to_string();
        let mut second = journal(ID_A);
        second.workflow_name = "second".to_string();

        let (first_result, second_result) = std::thread::scope(|scope| {
            let first_dir = journal_dir.clone();
            let first_barrier = std::sync::Arc::clone(&barrier);
            let first_handle = scope.spawn(move || {
                first_barrier.wait();
                write_journal_create_atomic(&first_dir, &mut first)
            });
            let second_dir = journal_dir.clone();
            let second_handle = scope.spawn(move || {
                barrier.wait();
                write_journal_create_atomic(&second_dir, &mut second)
            });
            (first_handle.join().unwrap(), second_handle.join().unwrap())
        });

        assert_eq!(
            usize::from(first_result.is_ok()) + usize::from(second_result.is_ok()),
            1
        );
        for error in [first_result, second_result]
            .into_iter()
            .filter_map(Result::err)
        {
            assert!(matches!(error, WorkflowError::JournalAlreadyExists { .. }));
        }
        let stored = read_journal(&journal_dir, ID_A).unwrap();
        assert!(matches!(stored.workflow_name.as_str(), "first" | "second"));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_sets_private_directory_and_file_permissions() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);

        write_journal_create_atomic(&journal_dir, &mut journal).unwrap();

        let directory_mode = std::fs::metadata(&journal_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(journal_path(&journal_dir, &journal.wf_run_id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(directory_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    #[test]
    fn failed_atomic_rename_cleans_up_the_temporary_file() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);
        std::fs::create_dir_all(journal_path(&journal_dir, &journal.wf_run_id)).unwrap();

        let error = write_journal_atomic(&journal_dir, &mut journal).unwrap_err();
        assert!(matches!(error, WorkflowError::WriteJournal { .. }));
        let has_temp = std::fs::read_dir(&journal_dir).unwrap().any(|entry| {
            let name = entry.unwrap().file_name();
            let name = name.to_string_lossy();
            name.starts_with('.') && name.ends_with(".tmp")
        });
        assert!(!has_temp);
    }

    /// A scanner that briefly holds the previous journal open without delete
    /// sharing (as antivirus and indexing services do right after a write)
    /// makes a Windows replace fail with `ERROR_ACCESS_DENIED`. The update
    /// waits that hold out instead of failing the workflow.
    #[cfg(windows)]
    #[test]
    fn replace_waits_out_a_transient_hold_on_the_previous_journal() {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_SHARE_READ: u32 = 0x1;

        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);
        write_journal_create_atomic(&journal_dir, &mut journal).unwrap();
        let path = journal_path(&journal_dir, &journal.wf_run_id);

        let hold = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(hold);
        });

        journal.workflow_name = "updated while held".into();
        write_journal_atomic(&journal_dir, &mut journal).unwrap();
        release.join().unwrap();
        assert_eq!(
            read_journal_for_id(&journal_dir, &journal.wf_run_id)
                .unwrap()
                .workflow_name,
            "updated while held"
        );
    }

    /// An on-access scanner can hold a freshly published journal without
    /// delete sharing for longer than the replace retry window. Outside the
    /// test suite, a standalone loop of the same create, fsync, close and
    /// rename steps saw such holds last 0.3 s to 1.2 s; inside the parallel
    /// suite they reached past 10 s. The holder is a kernel-mode opener:
    /// `FileProcessIdsUsingFileInformation` lists only process 0 on the
    /// destination, never the writing process or another user process.
    /// While the hold lasts, neither the POSIX-semantics rename nor
    /// `MoveFileExW` can replace the name; both fail with
    /// `ERROR_ACCESS_DENIED`. This test stands in for that holder with a
    /// user-mode handle held for 1.5 s.
    #[cfg(windows)]
    #[test]
    fn replace_waits_out_a_hold_longer_than_one_second() {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;

        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);
        write_journal_create_atomic(&journal_dir, &mut journal).unwrap();
        let path = journal_path(&journal_dir, &journal.wf_run_id);

        let hold = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            drop(hold);
        });

        journal.workflow_name = "updated after a long hold".into();
        let result = write_journal_atomic(&journal_dir, &mut journal);
        release.join().unwrap();
        result.unwrap();
        assert_eq!(
            read_journal_for_id(&journal_dir, &journal.wf_run_id)
                .unwrap()
                .workflow_name,
            "updated after a long hold"
        );
    }

    /// A reader that opens the previous journal the default Rust way (read,
    /// write and delete sharing) and keeps it open longer than any retry
    /// window must not block an update: a POSIX-semantics rename replaces a
    /// file held with delete sharing immediately.
    #[cfg(windows)]
    #[test]
    fn replace_succeeds_while_a_delete_sharing_reader_holds_the_previous_journal() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);
        write_journal_create_atomic(&journal_dir, &mut journal).unwrap();
        let path = journal_path(&journal_dir, &journal.wf_run_id);

        let hold = std::fs::File::open(&path).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(2500));
            drop(hold);
        });

        journal.workflow_name = "updated while read".into();
        let result = write_journal_atomic(&journal_dir, &mut journal);
        let reader_still_open = !release.is_finished();
        release.join().unwrap();
        result.unwrap();
        assert!(reader_still_open, "the update waited for the reader");
        assert_eq!(
            read_journal_for_id(&journal_dir, &journal.wf_run_id)
                .unwrap()
                .workflow_name,
            "updated while read"
        );
    }

    #[test]
    fn replace_publishes_the_complete_journal_and_leaves_no_temporary_file() {
        let dir = TempDir::new().unwrap();
        let journal_dir = dir.path().join("journals");
        let mut journal = journal(ID_A);
        write_journal_create_atomic(&journal_dir, &mut journal).unwrap();

        journal.workflow_name = "replaced".into();
        write_journal_atomic(&journal_dir, &mut journal).unwrap();

        let path = journal_path(&journal_dir, &journal.wf_run_id);
        let stored: WorkflowJournal =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.workflow_name, "replaced");
        assert_eq!(stored.wf_run_id, journal.wf_run_id);
        let names: Vec<_> = std::fs::read_dir(&journal_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![path.file_name().unwrap().to_os_string()]);
    }

    #[test]
    fn journal_step_status_tokens_match_serde_snake_case() {
        assert_eq!(JournalStepStatus::Pending.as_str(), "pending");
        assert_eq!(JournalStepStatus::Success.to_string(), "success");
        assert_eq!(JournalStepStatus::Skipped.as_str(), "skipped");
    }
}
