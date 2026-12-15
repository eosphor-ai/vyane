use crate::{
    policy::Stamp,
    slots::{Maintenance, Run},
    snapshot::Snapshot,
    sys_windows::{self as sys, Acl, ReadOnly, Sid, open_file, pin_dir},
    *,
};
use fs4::fs_std::FileExt;
use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
    path::Component,
    thread::sleep,
};

const MARKER: &str = ".vyane-agy-appcontainer";
const LOG_SCAN_MAX_BYTES: u64 = 4 * 1024 * 1024;
const OAUTH_LOG_PREFIXES: &[&[u8]] = &[b"ya29.", b"1//0"];

struct Root<'a> {
    path: &'a Path,
    sid: Sid,
    ro: ReadOnly,
    pins: Vec<File>,
}

impl<'a> Root<'a> {
    fn open(path: &'a Path, name: &str, initialize: bool) -> io::Result<Option<Self>> {
        let name = validate_profile_name(name)?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let mut pins = match sys::pin_chain(parent) {
            Err(e) if !initialize && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            pins => pins?,
        };
        let missing = match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(e),
            Ok(meta) if snapshot::link(&meta) || !meta.is_dir() => {
                return Err(io::Error::other("invalid sandbox root"));
            }
            Ok(_) => false,
        };
        if missing && !initialize {
            return Ok(None);
        }
        let sid = Sid::derive(name)?;
        let ro = ReadOnly {
            dir: Acl::filesystem(&sid, false, true)?,
            file: Acl::filesystem(&sid, false, false)?,
        };
        let home = Acl::filesystem(&sid, true, true)?;
        if missing {
            ro.dir.mkdir(path)?;
            policy::write_ignore(ro.file.create(&path.join(".kopiaignore"))?)?;
            for dir in ["bin", "work", "slots"] {
                ro.dir.mkdir(&path.join(dir))?;
            }
            let base = path.join("home");
            home.mkdir(&base)?;
            for dir in [
                "AppData",
                "AppData/Local",
                "AppData/Local/Temp",
                "AppData/Roaming",
                ".config",
                ".local",
                ".local/share",
                ".local/state",
                ".cache",
            ] {
                home.mkdir(&base.join(dir))?;
            }
            ro.file.create(&path.join(MARKER))?.write_all(b"vyane\n")?;
        }
        for dir in ["", "home", "bin", "work", "slots"] {
            let pin = pin_dir(&path.join(dir))?;
            (if dir == "home" { &home } else { &ro.dir }).validate(&pin)?;
            pins.push(pin);
        }
        ro.file.validate(&open_file(&path.join(MARKER))?)?;
        // Refuse extra files on the executable search path. In-progress
        // copies have no extension and cannot impersonate a DLL.
        for entry in fs::read_dir(path.join("bin"))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            if !matches!(name, "agy.exe" | "agy.exe.source") && uuid::Uuid::parse_str(name).is_err()
            {
                return Err(io::Error::other("unexpected sandbox binary"));
            }
            if snapshot::link(&entry.metadata()?) {
                return Err(io::Error::other("unexpected binary link"));
            }
        }
        let mut root = Self {
            path,
            sid,
            ro,
            pins,
        };
        if initialize {
            if !root.backup()? {
                return Err(io::Error::other("missing backup protection"));
            }
            root.sid = Sid::create(name)?;
            if !root.sid.registered()? {
                return Err(io::Error::other("profile registration failed"));
            }
        }
        Ok(Some(root))
    }
    fn backup(&self) -> io::Result<bool> {
        match open_file(&self.path.join(".kopiaignore")) {
            Ok(file) => {
                self.ro.file.validate(&file)?;
                policy::check_ignore(file)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn inspect(&self) -> io::Result<Status> {
        Ok(Status {
            initialized: true,
            registered: self.sid.registered()?,
            backup_exclusions: self.backup()?,
            login_store_present: store_present(&self.path.join("home"), 0)?,
        })
    }

    fn stage(&self, source: &Path) -> io::Result<()> {
        let _pins = sys::pin_chain(source.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        let mut file = open_file(source)?;
        let digest = policy::hash(&mut file)?;
        let bin = self.path.join("bin");
        let image = bin.join("agy.exe");
        let stamp = bin.join("agy.exe.source");
        let mut bytes = Vec::new();
        if let Some(f) = optional_file(&stamp)? {
            self.ro.file.validate(&f)?;
            f.take(4096).read_to_end(&mut bytes)?;
        }
        if let Some(mut copy) = optional_file(&image)? {
            self.ro.file.validate(&copy)?;
            if Stamp::matches(&bytes, &digest, &policy::hash(&mut copy)?) {
                return Ok(());
            }
            if sys::image_busy(&image)? {
                return Err(io::Error::other("sandbox image in use"));
            }
        }
        file.rewind()?;
        let temp = bin.join(uuid::Uuid::now_v7().to_string());
        let result = (|| -> io::Result<()> {
            io::copy(&mut file, &mut self.ro.file.create(&temp)?)?;
            let verified = Stamp::verified(digest, policy::hash(&mut open_file(&temp)?)?)?;
            fs::rename(&temp, &image)?;
            serde_json::to_writer(self.ro.file.create(&temp)?, &verified)?;
            fs::rename(&temp, &stamp)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn optional_file(path: &Path) -> io::Result<Option<File>> {
    match open_file(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn store_present(path: &Path, depth: usize) -> io::Result<bool> {
    if depth > 64 {
        return Err(io::Error::other("home nesting limit"));
    }
    let _pin = pin_dir(path)?;
    let mut found = false;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if snapshot::link(&meta) {
            return Err(io::Error::other("unexpected home reparse point"));
        }
        if meta.is_dir() {
            found |= store_present(&entry.path(), depth + 1)?;
        } else if meta.is_file()
            && matches!(
                entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .as_str(),
                "antigravity-oauth-token" | "authstore.enc"
            )
        {
            found = true;
        }
    }
    Ok(found)
}

fn open_existing_lock_nofollow(path: &Path) -> io::Result<Option<File>> {
    let mut opts = File::options();
    opts.read(true).write(true).create(false).truncate(false);
    sys::no_follow(&mut opts);
    match opts.open(path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file() || snapshot::link(&meta) {
                return Err(io::Error::other("invalid lock file"));
            }
            Ok(Some(file))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Read-only scan of unlocked UUID subdirectories under `work/`. Never creates
/// `maintenance.lock` or `run.lock`, and never removes any file or directory.
fn count_stale_workdirs_readonly(work: &Path) -> io::Result<usize> {
    let _pin = pin_dir(work)?;
    let mut stale = 0usize;
    for entry in fs::read_dir(work)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok_and(|u| u.to_string() == s))
        {
            continue;
        }
        let sub = entry.path();
        let meta = match fs::symlink_metadata(&sub) {
            Ok(meta) => meta,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if !meta.is_dir() || snapshot::link(&meta) {
            return Err(io::Error::other("unexpected run directory"));
        }
        match open_existing_lock_nofollow(&sub.join("run.lock")) {
            Ok(None) => stale += 1,
            Ok(Some(lock)) => {
                if FileExt::try_lock_exclusive(&lock)? {
                    let _ = FileExt::unlock(&lock);
                    stale += 1;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(stale)
}

fn is_diagnostic_log_candidate(lower_name: &str) -> bool {
    let is_log_ext = lower_name.ends_with(".log") || lower_name.ends_with(".dmp");
    if !is_log_ext {
        return false;
    }
    // Never open files whose names resemble credential or token stores.
    !["token", "auth", "secret", "credential", "key", "oauth"]
        .iter()
        .any(|needle| lower_name.contains(needle))
}

fn count_byte_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// Count occurrences of known OAuth token prefixes inside `.log` and `.dmp`
/// files under `home/`. Never opens credential store files and never retains
/// or returns file contents.
fn count_log_token_prefixes(path: &Path, depth: usize) -> io::Result<usize> {
    if depth > 64 {
        return Err(io::Error::other("home nesting limit"));
    }
    let _pin = pin_dir(path)?;
    let mut hits = 0usize;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if snapshot::link(&meta) {
            return Err(io::Error::other("unexpected home reparse point"));
        }
        let child = entry.path();
        if meta.is_dir() {
            hits = hits.saturating_add(count_log_token_prefixes(&child, depth + 1)?);
        } else if meta.is_file() {
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !is_diagnostic_log_candidate(&lower) {
                continue;
            }
            let mut opts = File::options();
            opts.read(true);
            sys::no_follow(&mut opts);
            let Ok(file) = opts.open(&child) else {
                continue;
            };
            let Ok(fmeta) = file.metadata() else {
                continue;
            };
            if !fmeta.is_file() || snapshot::link(&fmeta) {
                continue;
            }
            let mut bytes = Vec::new();
            if file
                .take(LOG_SCAN_MAX_BYTES)
                .read_to_end(&mut bytes)
                .is_ok()
            {
                for prefix in OAUTH_LOG_PREFIXES {
                    hits = hits.saturating_add(count_byte_occurrences(&bytes, prefix));
                }
            }
        }
    }
    Ok(hits)
}

pub fn status_with_profile(path: &Path, name: &str) -> io::Result<Status> {
    inspect(path, name)
}

fn inspect(path: &Path, name: &str) -> io::Result<Status> {
    let name = validate_profile_name(name)?;
    match Root::open(path, name, false)? {
        None => Ok(Status {
            registered: Sid::derive(name)?.registered()?,
            ..Default::default()
        }),
        Some(root) => root.inspect(),
    }
}

pub fn diagnose_with_profile(path: &Path, name: &str) -> io::Result<Diagnostics> {
    let name = validate_profile_name(name)?;
    let registered = Sid::derive(name)?.registered()?;
    let opened = match Root::open(path, name, false) {
        Ok(None) => {
            return Ok(Diagnostics {
                status: Status {
                    registered,
                    ..Default::default()
                },
                sddl_valid: false,
                orphan_workdirs: 0,
                token_leak_hits: 0,
                error: None,
            });
        }
        Ok(Some(root)) => root,
        Err(err) => {
            return Ok(Diagnostics {
                status: Status {
                    registered,
                    ..Default::default()
                },
                sddl_valid: false,
                orphan_workdirs: 0,
                token_leak_hits: 0,
                error: Some(err.to_string()),
            });
        }
    };
    match opened.inspect() {
        Ok(status) => {
            let orphan_workdirs = count_stale_workdirs_readonly(&path.join("work"))?;
            let token_leak_hits = count_log_token_prefixes(&path.join("home"), 0)?;
            Ok(Diagnostics {
                status,
                sddl_valid: true,
                orphan_workdirs,
                token_leak_hits,
                error: None,
            })
        }
        Err(err) => Ok(Diagnostics {
            status: Status {
                registered,
                initialized: true,
                ..Default::default()
            },
            sddl_valid: false,
            orphan_workdirs: 0,
            token_leak_hits: 0,
            error: Some(err.to_string()),
        }),
    }
}

pub fn reap_stale_sandboxes_with_profile(path: &Path, name: &str) -> io::Result<usize> {
    let name = validate_profile_name(name)?;
    let Some(_root) = Root::open(path, name, false)? else {
        return Ok(0);
    };
    Maintenance::acquire(&path.join("slots"))?.reap(&path.join("work"))
}

fn pin_existing_ancestors(parent: &Path) -> io::Result<Vec<File>> {
    let mut pins = Vec::new();
    for ancestor in parent.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match pin_dir(ancestor) {
            Ok(pin) => pins.push(pin),
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(pins)
}

fn verify_sandbox_idle_before_uninstall(path: &Path) -> io::Result<()> {
    let _root_pin = pin_dir(path)?;
    let mut held_locks = Vec::new();

    let slots_dir = path.join("slots");
    match fs::symlink_metadata(&slots_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) => {
            if !meta.is_dir() || snapshot::link(&meta) {
                return Err(io::Error::other("unsafe sandbox slots directory"));
            }
            let _slots_pin = pin_dir(&slots_dir)?;
            let mut maint_opts = File::options();
            maint_opts
                .read(true)
                .write(true)
                .create(true)
                .truncate(false);
            sys::no_follow(&mut maint_opts);
            let maint = maint_opts.open(slots_dir.join("maintenance.lock"))?;
            let maint_meta = maint.metadata()?;
            if !maint_meta.is_file() || snapshot::link(&maint_meta) {
                return Err(io::Error::other("invalid maintenance lock file"));
            }
            if !FileExt::try_lock_exclusive(&maint)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "sandbox maintenance lock is busy",
                ));
            }
            held_locks.push(maint);

            for index in 0..6 {
                let slot_path = slots_dir.join(format!("slot-{index}.lock"));
                if let Some(slot_file) = open_existing_lock_nofollow(&slot_path)? {
                    if !FileExt::try_lock_exclusive(&slot_file)? {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "sandbox has an active slot lock",
                        ));
                    }
                    held_locks.push(slot_file);
                }
            }
        }
    }

    let work_dir = path.join("work");
    match fs::symlink_metadata(&work_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) => {
            if !meta.is_dir() || snapshot::link(&meta) {
                return Err(io::Error::other("unsafe sandbox work directory"));
            }
            let _work_pin = pin_dir(&work_dir)?;
            for entry in fs::read_dir(&work_dir)? {
                let entry = entry?;
                let sub = entry.path();
                let sub_meta = fs::symlink_metadata(&sub)?;
                if snapshot::link(&sub_meta) {
                    return Err(io::Error::other("unsafe reparse point in sandbox work"));
                }
                if sub_meta.is_dir()
                    && let Some(run_lock) = open_existing_lock_nofollow(&sub.join("run.lock"))?
                {
                    if !FileExt::try_lock_exclusive(&run_lock)? {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "sandbox has an active run lock",
                        ));
                    }
                    held_locks.push(run_lock);
                }
            }
        }
    }

    let bin_dir = path.join("bin");
    match fs::symlink_metadata(&bin_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) => {
            if !meta.is_dir() || snapshot::link(&meta) {
                return Err(io::Error::other("unsafe sandbox bin directory"));
            }
            let _bin_pin = pin_dir(&bin_dir)?;
            let image = bin_dir.join("agy.exe");
            match fs::symlink_metadata(&image) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
                Ok(img_meta) => {
                    if !img_meta.is_file() || snapshot::link(&img_meta) {
                        return Err(io::Error::other("unsafe sandbox image"));
                    }
                    if sys::image_busy(&image)? {
                        return Err(io::Error::other("sandbox image in use"));
                    }
                }
            }
        }
    }

    Ok(())
}

fn retry_io(mut op: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for delay in [20, 50, 150, 300] {
        match op() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => sleep(Duration::from_millis(delay)),
        }
    }
    match op() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

// Windows-only module: `set_readonly(false)` clears `FILE_ATTRIBUTE_READONLY`
// without altering NTFS DACLs before `remove_file`.
#[allow(clippy::permissions_set_readonly_false)]
fn remove_tree_nofollow(dir: &Path, depth: usize) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::other("sandbox directory nesting limit"));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let child = entry.path();
        let meta = match fs::symlink_metadata(&child) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if snapshot::link(&meta) {
            // Unlink the reparse point itself; never traverse into its target.
            retry_io(|| fs::remove_dir(&child).or_else(|_| fs::remove_file(&child)))?;
        } else if meta.is_dir() {
            remove_tree_nofollow(&child, depth + 1)?;
        } else {
            if meta.permissions().readonly() {
                let mut perms = meta.permissions();
                perms.set_readonly(false);
                let _ = fs::set_permissions(&child, perms);
            }
            retry_io(|| fs::remove_file(&child))?;
        }
    }
    retry_io(|| fs::remove_dir(dir))
}

/// Fail-closed uninstall: verifies `.vyane-agy-appcontainer` marker and zero
/// active locks/processes before removing the sandbox root and unregistering
/// the validated AppContainer profile. Idempotent when already absent.
pub fn uninstall_with_profile(path: &Path, name: &str) -> io::Result<UninstallOutcome> {
    let name = validate_profile_name(name)?;
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected normalized absolute sandbox root path",
        ));
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let _parent_pins = pin_existing_ancestors(parent)?;

    let root_removed = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
        Ok(meta) => {
            if snapshot::link(&meta) || !meta.is_dir() {
                return Err(io::Error::other(
                    "refusing to uninstall non-directory or reparse-point sandbox root",
                ));
            }
            // Refuse unmarked directories before touching any files or profile.
            let marker_path = path.join(MARKER);
            let marker = open_file(&marker_path).map_err(|_| {
                io::Error::other(
                    "refusing to uninstall directory without .vyane-agy-appcontainer marker",
                )
            })?;
            drop(marker);

            verify_sandbox_idle_before_uninstall(path)?;
            remove_tree_nofollow(path, 0)?;
            if path.try_exists()? {
                return Err(io::Error::other("sandbox root still exists after removal"));
            }
            true
        }
    };

    let sid = Sid::derive(name)?;
    let profile_deleted = if sid.registered()? {
        sys::delete_profile(name)?;
        if sid.registered()? {
            return Err(io::Error::other(
                "AppContainer profile remained registered after uninstall",
            ));
        }
        true
    } else {
        false
    };

    Ok(UninstallOutcome {
        profile_deleted,
        root_removed,
    })
}

pub(crate) struct Active {
    pub(crate) process: sys::Process,
    _run: Option<Run>,
    _slot: File,
    _pins: Vec<File>,
}

/// Explicit interactive initialization. The parent of root must already exist.
pub fn login_with_profile(path: &Path, executable: &Path, name: &str) -> io::Result<Child> {
    launch(path, name, executable, None)
}

pub fn run_in_appcontainer_with_profile(
    spec: &AppContainerSpec<'_>,
    name: &str,
) -> io::Result<Child> {
    launch(spec.root, name, spec.executable, Some(spec))
}

fn launch(
    path: &Path,
    name: &str,
    exe: &Path,
    spec: Option<&AppContainerSpec<'_>>,
) -> io::Result<Child> {
    let name = validate_profile_name(name)?;
    if spec.is_some_and(|s| s.sandbox != Sandbox::ReadOnly) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let root = Root::open(path, name, spec.is_none())?.ok_or(io::ErrorKind::NotFound)?;
    let status = root.inspect()?;
    if !status.backup_exclusions || (spec.is_some() && !status.available()) {
        return Err(io::Error::other("sandbox requires login or maintenance"));
    }
    let locks = path.join("slots");
    let slot = slots::slot(&locks)?;
    let work = path.join("work");
    let guard = Maintenance::acquire(&locks)?;
    guard.reap(&work)?;
    let mut args = Vec::new();
    let run = if let Some(spec) = spec {
        let run = guard.start(&work, |p| root.ro.dir.mkdir(p))?;
        drop(guard);
        let mut hidden = spec.hide_paths.to_vec();
        hidden.push(path.to_owned());
        Snapshot::new(spec.workspace, &hidden)?.copy(&run.path, &root.ro)?;
        args.extend_from_slice(spec.args);
        args.push("--workspace".into());
        args.push(run.path.clone().into_os_string());
        Some(run)
    } else {
        drop(guard);
        None
    };
    let _stage = Maintenance::acquire(&locks)?;
    root.stage(exe)?;
    let home = path.join("home");
    let cwd = run.as_ref().map_or(home.as_path(), |r| r.path.as_path());
    let mut process = sys::spawn(&root.sid, path, cwd, &args, spec.is_none())?;
    Ok(Child {
        stdin: process.stdin.take(),
        stdout: process.stdout.take(),
        stderr: process.stderr.take(),
        inner: Active {
            process,
            _run: run,
            _slot: slot,
            _pins: root.pins,
        },
    })
}

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod kernel_tests;
