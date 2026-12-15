//! Safe retention targets and explicit ledger/feedback deletion.
//! Task eligibility comes only from current, read-only SQLite metadata.
//! Never recurse into unknown directories or delete the monthly archives.

use crate::task::{LOCAL_TASK_OWNER, is_local_dispatch, tasks_root};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};
use vyane_ledger::audit::LOG_BACKUPS;
use vyane_task::{ControllerRef, SqliteTaskStore, TaskOrigin};

use anyhow::{Context, Result, bail};
use vyane_service::StoragePaths;

use crate::cli::{CleanArgs, CleanWhat};

const ARCHIVE_DIR_NAME: &str = "history-archive";
const CONFIRMATION: &str = concat!(
    "Refusing to delete local Vyane data without --yes. ",
    "Use --dry-run to preview or pass --yes to delete."
);

struct TargetPlan {
    name: &'static str,
    files: Vec<TargetFile>,
}

struct TargetFile {
    path: PathBuf,
    bytes: u64,
}

pub fn run(args: CleanArgs) -> Result<ExitCode> {
    if !args.dry_run && !args.yes {
        eprintln!("{}", crate::output::format_error_line(CONFIRMATION));
        return Ok(ExitCode::from(2));
    }
    let paths = StoragePaths::resolve().context("could not resolve the Vyane data directory")?;
    let cutoff = SystemTime::now() - Duration::from_secs(30 * 86_400);
    if matches!(args.what, CleanWhat::Tasks) {
        return clean_tasks(&paths, cutoff, args.dry_run);
    }
    if matches!(args.what, CleanWhat::Logs) {
        return clean_logs(&paths, cutoff, args.dry_run);
    }
    let plans = plan_targets(&paths, args.what)?;
    apply_plans(&plans, &archive_dir(&paths), args.dry_run)
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    meta.file_type().is_symlink()
}

fn real_dir(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.is_dir() && !is_link(&meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn expired_file(path: &Path, cutoff: SystemTime) -> io::Result<Option<TargetFile>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if is_link(&meta) || !meta.is_file() || meta.modified()? > cutoff {
        return Ok(None);
    }
    Ok(Some(TargetFile {
        path: path.to_owned(),
        bytes: meta.len(),
    }))
}

fn clean_logs(paths: &StoragePaths, cutoff: SystemTime, dry_run: bool) -> Result<ExitCode> {
    let mut plan = TargetPlan {
        name: "logs",
        files: Vec::new(),
    };
    if real_dir(&paths.data_dir)? {
        #[cfg(windows)]
        let _pin = vyane_core::pin_directory(&paths.data_dir)?;
        for base in ["daemon.log", "audit.jsonl"] {
            for index in 1..=LOG_BACKUPS {
                let path = paths.data_dir.join(format!("{base}.{index}"));
                if let Some(file) = expired_file(&path, cutoff)? {
                    if !dry_run {
                        delete_target(&path, &archive_dir(paths))?;
                    }
                    plan.files.push(file);
                }
            }
        }
    }
    if plan.files.is_empty() {
        write_line("  Nothing to clean.")?;
    } else {
        write_line(&removal_line(&plan, dry_run))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn expired_task(paths: &StoragePaths, id: &str, cutoff: SystemTime) -> Result<Option<TargetPlan>> {
    let Some(record) =
        SqliteTaskStore::get_readonly(&paths.task_metadata_db_path(), LOCAL_TASK_OWNER, id)?
    else {
        return Ok(None);
    };
    if !is_local_dispatch(&record, TaskOrigin::CliDetached)
        || !record.state.is_terminal()
        || record
            .finished_at
            .is_none_or(|at| at > chrono::DateTime::<chrono::Utc>::from(cutoff))
        || record.lease.is_some()
    {
        return Ok(None);
    }
    if let Some(controller) = record.controller {
        match controller {
            ControllerRef::ProcessGroup { pid, pgid, .. }
                if !crate::task::proc::pid_alive(pid)
                    && !crate::task::proc::process_group_alive(pgid) => {}
            _ => return Ok(None),
        }
    }
    let dir = tasks_root(&paths.data_dir).join(id);
    if !real_dir(&dir)? {
        return Ok(None);
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Ok(None);
        };
        // A remaining controller or recovery plan may still need attention.
        // Legacy, user-added and nested artifacts are never swept.
        if !matches!(name, "output.txt" | "task.log" | ".harness-controller.lock")
            && !(1..=LOG_BACKUPS).any(|n| name == format!("task.log.{n}"))
        {
            return Ok(None);
        }
        let Some(file) = expired_file(&entry.path(), cutoff)? else {
            return Ok(None);
        };
        files.push(file);
    }
    Ok(Some(TargetPlan {
        name: "tasks",
        files,
    }))
}

fn clean_tasks(paths: &StoragePaths, cutoff: SystemTime, dry_run: bool) -> Result<ExitCode> {
    let root = tasks_root(&paths.data_dir);
    let mut count = 0;
    if real_dir(&paths.data_dir)? && real_dir(&root)? {
        #[cfg(windows)]
        let _root_pin = vyane_core::pin_directory(&root)?;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str() else {
                continue;
            };
            // Detached submissions use canonical UUIDv7 directory names.
            if !uuid::Uuid::parse_str(id)
                .is_ok_and(|v| v.get_version_num() == 7 && v.to_string() == id)
                || !real_dir(&entry.path())?
            {
                continue;
            }
            #[cfg(windows)]
            let pin = vyane_core::pin_directory(entry.path())?;
            let Some(plan) = expired_task(paths, id, cutoff)? else {
                continue;
            };
            if !dry_run {
                for file in &plan.files {
                    if !real_dir(&root)?
                        || !real_dir(&entry.path())?
                        || expired_file(&file.path, cutoff)?.is_none()
                    {
                        bail!("task files changed during cleanup");
                    }
                    delete_target(&file.path, &archive_dir(paths))?;
                }
                #[cfg(windows)]
                drop(pin);
                // Never recurse, even if a new file appeared during cleanup.
                fs::remove_dir(entry.path())?;
            }
            count += 1;
            write_line(&format!("{} ({id})", removal_line(&plan, dry_run)))?;
        }
    }
    if count == 0 {
        write_line("  Nothing to clean.")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn archive_dir(paths: &StoragePaths) -> PathBuf {
    paths.data_dir.join(ARCHIVE_DIR_NAME)
}

fn plan_targets(paths: &StoragePaths, what: CleanWhat) -> Result<Vec<TargetPlan>> {
    let archive = archive_dir(paths);
    let mut plans = Vec::new();
    if matches!(what, CleanWhat::All | CleanWhat::History) {
        plans.push(plan_history(paths, &archive)?);
    }
    if matches!(what, CleanWhat::All | CleanWhat::Feedback) {
        plans.push(plan_feedback(paths, &archive)?);
    }
    Ok(plans)
}

fn plan_history(paths: &StoragePaths, archive: &Path) -> Result<TargetPlan> {
    let mut files = Vec::new();
    if let Some(primary) = require_file_or_absent(&paths.ledger_path)? {
        refuse_archive(&primary.path, archive)?;
        files.push(primary);
    }
    if let Some(name) = paths.ledger_path.file_name().and_then(|name| name.to_str()) {
        files.extend(rotate_sidecars(&paths.data_dir, name, archive)?);
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    files.dedup_by(|left, right| left.path == right.path);
    Ok(TargetPlan {
        name: "history",
        files,
    })
}

fn plan_feedback(paths: &StoragePaths, archive: &Path) -> Result<TargetPlan> {
    let mut files = Vec::new();
    if let Some(primary) = require_file_or_absent(&paths.feedback_path())? {
        refuse_archive(&primary.path, archive)?;
        files.push(primary);
    }
    Ok(TargetPlan {
        name: "feedback",
        files,
    })
}

fn rotate_sidecars(data_dir: &Path, ledger_name: &str, archive: &Path) -> Result<Vec<TargetFile>> {
    let mut files = Vec::new();
    let entries = match fs::read_dir(data_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(files),
        Err(err) => return Err(err).context("could not read the Vyane data directory"),
    };
    for entry in entries {
        let entry = entry.context("could not read the Vyane data directory")?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name == ARCHIVE_DIR_NAME || !is_ledger_rotate_sidecar(name, ledger_name) {
            continue;
        }
        let path = data_dir.join(name);
        if is_inside_archive(&path, archive) {
            continue;
        }
        if let Some(file) = optional_symlink_or_file(&path)? {
            files.push(file);
        }
    }
    Ok(files)
}

fn apply_plans(plans: &[TargetPlan], archive: &Path, dry_run: bool) -> Result<ExitCode> {
    let mut cleaned = 0usize;
    for plan in plans {
        if plan.files.is_empty() {
            if dry_run {
                write_line(&format!("  {}: not found (skip)", plan.name))?;
            }
            continue;
        }
        let message = removal_line(plan, dry_run);
        if !dry_run {
            for file in &plan.files {
                delete_target(&file.path, archive)?;
            }
        }
        write_line(&message)?;
        cleaned += 1;
    }
    if cleaned == 0 {
        write_line("  Nothing to clean.")?;
    } else if dry_run {
        write_line("")?;
        write_line("  (dry run \u{2014} no files removed)")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn removal_line(plan: &TargetPlan, dry_run: bool) -> String {
    let bytes = plan.files.iter().map(|file| file.bytes).sum::<u64>();
    let size = format_bytes(bytes);
    let verb = if dry_run { "Would remove" } else { "Cleaned" };
    if plan.files.len() == 1 {
        format!("  {verb} {} ({size} bytes)", plan.name)
    } else {
        format!(
            "  {verb} {} ({} files, {size} bytes)",
            plan.name,
            plan.files.len()
        )
    }
}

fn require_file_or_absent(path: &Path) -> Result<Option<TargetFile>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let kind = meta.file_type();
            if kind.is_dir() {
                bail!("{} is a directory and was not removed", file_label(path));
            }
            if kind.is_file() || kind.is_symlink() {
                Ok(Some(TargetFile {
                    path: path.to_path_buf(),
                    bytes: meta.len(),
                }))
            } else {
                bail!(
                    "{} is not a regular file and was not removed",
                    file_label(path)
                );
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).context(format!("could not stat {}", file_label(path))),
    }
}

fn optional_symlink_or_file(path: &Path) -> Result<Option<TargetFile>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let kind = meta.file_type();
            if kind.is_file() || kind.is_symlink() {
                Ok(Some(TargetFile {
                    path: path.to_path_buf(),
                    bytes: meta.len(),
                }))
            } else {
                Ok(None)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).context(format!("could not stat {}", file_label(path))),
    }
}

fn delete_target(path: &Path, archive: &Path) -> Result<()> {
    refuse_archive(path, archive)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            bail!("{} is a directory and was not removed", file_label(path));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).context(format!("could not stat {}", file_label(path))),
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).context(format!("could not remove {}", file_label(path))),
    }
}

fn refuse_archive(path: &Path, archive: &Path) -> Result<()> {
    if is_inside_archive(path, archive) {
        bail!("refusing to delete a path inside history-archive");
    }
    Ok(())
}

fn is_inside_archive(path: &Path, archive: &Path) -> bool {
    path.starts_with(archive)
}

/// A rotate sidecar is a direct sibling of the ledger whose name ends in
/// `.rotate` and is that ledger's file name, with an optional extra dotted
/// suffix and an optional leading dot.
fn is_ledger_rotate_sidecar(name: &str, ledger_file_name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".rotate") else {
        return false;
    };
    if stem == ledger_file_name {
        return true;
    }
    if stem
        .strip_prefix(ledger_file_name)
        .is_some_and(|rest| rest.starts_with('.'))
    {
        return true;
    }
    let Some(hidden) = stem.strip_prefix('.') else {
        return false;
    };
    hidden == ledger_file_name
        || hidden
            .strip_prefix(ledger_file_name)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file")
        .to_string()
}

fn format_bytes(bytes: u64) -> String {
    let digits = bytes.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().rev().enumerate() {
        if index > 0 && index.is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    grouped.chars().rev().collect()
}

fn write_line(line: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").context("could not write the clean result")?;
    stdout.flush().context("could not write the clean result")?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn task_cleanup_requires_old_terminal_metadata_and_known_expired_files() {
        use super::{SqliteTaskStore, StoragePaths, TaskOrigin, clean_tasks, tasks_root};
        use std::{
            fs,
            time::{Duration, SystemTime},
        };
        use vyane_task::{NewTask, TaskKind, TaskSettlement, TaskStore as _};
        let temp = crate::test_support::private_tempdir();
        let paths = StoragePaths::from_data_dir(temp.path());
        let root = tasks_root(temp.path());
        let db = paths.task_metadata_db_path();
        let old = SystemTime::now() - Duration::from_secs(40 * 86400);
        let cutoff = SystemTime::now() - Duration::from_secs(30 * 86400);
        let orphan = root.join(uuid::Uuid::now_v7().to_string());
        fs::create_dir_all(&orphan).unwrap();
        assert_eq!(
            clean_tasks(&paths, cutoff, false).unwrap(),
            std::process::ExitCode::SUCCESS
        );
        assert!(!db.exists());
        let store = SqliteTaskStore::open(&db).unwrap();
        let mut kept = vec![orphan];
        let mut finished = None;
        for case in [
            "eligible",
            "queued",
            "recent",
            "foreign",
            "daemon",
            "unknown",
            "fresh-file",
            "nested",
        ] {
            let id = uuid::Uuid::now_v7().to_string();
            let dir = root.join(&id);
            fs::create_dir(&dir).unwrap();
            let owner = if case == "foreign" { "other" } else { "local" };
            let origin = if case == "daemon" {
                TaskOrigin::Daemon
            } else {
                TaskOrigin::CliDetached
            };
            let row = store
                .create(
                    owner,
                    NewTask {
                        id: id.clone(),
                        kind: TaskKind::Dispatch,
                        origin,
                        task_digest: "a".repeat(64),
                        target_key: "test".into(),
                        created_at: old.into(),
                    },
                )
                .unwrap();
            if case != "queued" {
                store
                    .settle(
                        owner,
                        &id,
                        row.revision,
                        row.executor_epoch,
                        TaskSettlement::Cancelled {
                            ledger_run_id: None,
                            persistence: None,
                        },
                        if case == "recent" {
                            chrono::Utc::now()
                        } else {
                            old.into()
                        },
                    )
                    .unwrap();
            }
            for name in ["task.log", "task.log.1", "output.txt"] {
                let file = fs::File::create(dir.join(name)).unwrap();
                if case != "fresh-file" || name != "output.txt" {
                    file.set_modified(old).unwrap();
                }
            }
            if case == "unknown" {
                fs::File::create(dir.join("notes"))
                    .unwrap()
                    .set_modified(old)
                    .unwrap();
            } else if case == "nested" {
                fs::create_dir(dir.join("child")).unwrap();
            }
            if case == "eligible" {
                finished = Some((dir, id));
            } else {
                kept.push(dir);
            }
        }
        drop(store);
        let (dir, id) = finished.unwrap();
        let before = fs::read(&db).unwrap();
        assert_eq!(
            clean_tasks(&paths, cutoff, true).unwrap(),
            std::process::ExitCode::SUCCESS
        );
        assert!(dir.join("output.txt").exists());
        assert_eq!(
            clean_tasks(&paths, cutoff, false).unwrap(),
            std::process::ExitCode::SUCCESS
        );
        assert!(!dir.exists());
        assert!(kept.iter().all(|path| path.is_dir()));
        assert!(
            kept.iter()
                .skip(1)
                .all(|path| path.join("task.log").exists())
        );
        assert_eq!(before, fs::read(&db).unwrap());
        assert!(
            SqliteTaskStore::get_readonly(&db, "local", &id)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn write_path_clean_accepts_explicit_retention_targets() {
        use clap::Parser as _;
        for what in ["logs", "tasks"] {
            assert!(crate::cli::Cli::try_parse_from(["vyane", "clean", what, "--dry-run"]).is_ok());
        }
    }

    use std::path::Path;

    use super::{format_bytes, is_inside_archive, is_ledger_rotate_sidecar};

    #[test]
    fn rotate_sidecar_names_match_only_the_ledger() {
        let ledger = "ledger.jsonl";
        assert!(is_ledger_rotate_sidecar("ledger.jsonl.rotate", ledger));
        assert!(is_ledger_rotate_sidecar(
            "ledger.jsonl.partial.rotate",
            ledger
        ));
        assert!(is_ledger_rotate_sidecar(".ledger.jsonl.rotate", ledger));
        assert!(is_ledger_rotate_sidecar(".ledger.jsonl.1.rotate", ledger));
        assert!(!is_ledger_rotate_sidecar("ledger.jsonl", ledger));
        assert!(!is_ledger_rotate_sidecar("ledger.jsonl.rotate.tmp", ledger));
        assert!(!is_ledger_rotate_sidecar("ledger.jsonl.tmp", ledger));
        assert!(!is_ledger_rotate_sidecar("feedback.jsonl.rotate", ledger));
        assert!(!is_ledger_rotate_sidecar("notes.rotate", ledger));
        assert!(!is_ledger_rotate_sidecar("history-archive", ledger));
        assert!(!is_ledger_rotate_sidecar("2026-11.jsonl.gz", ledger));
    }

    #[test]
    fn byte_counts_use_thousands_separators() {
        assert_eq!(format_bytes(0), "0");
        assert_eq!(format_bytes(999), "999");
        assert_eq!(format_bytes(1000), "1,000");
        assert_eq!(format_bytes(1_234_567), "1,234,567");
    }

    #[test]
    fn archive_protection_is_component_wise() {
        let archive = Path::new("/data/history-archive");
        assert!(is_inside_archive(
            Path::new("/data/history-archive"),
            archive
        ));
        assert!(is_inside_archive(
            Path::new("/data/history-archive/2026-11.jsonl.gz"),
            archive
        ));
        assert!(!is_inside_archive(
            Path::new("/data/history-archive-extra"),
            archive
        ));
        assert!(!is_inside_archive(Path::new("/data/ledger.jsonl"), archive));
    }
}
