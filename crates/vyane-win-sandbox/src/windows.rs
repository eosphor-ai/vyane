use crate::{
    policy::Stamp,
    slots::{Maintenance, Run, SlotGuard},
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
            && entry
                .file_name()
                .to_str()
                .is_some_and(policy::is_known_login_store_filename)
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

pub fn is_profile_registered(name: &str) -> io::Result<bool> {
    let name = validate_profile_name(name)?;
    Sid::derive(name)?.registered()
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

fn open_or_create_lock_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = File::options();
    opts.read(true).write(true).create(true).truncate(false);
    sys::no_follow(&mut opts);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || snapshot::link(&meta) {
        return Err(io::Error::other("invalid lock file"));
    }
    Ok(file)
}

fn probe_root_deletable(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let probe = fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let meta = probe.metadata()?;
    if !meta.is_dir() || snapshot::link(&meta) {
        return Err(io::Error::other("unsafe sandbox root directory"));
    }
    Ok(())
}

/// Exclusive lock and directory-pin ownership held across the entire uninstall
/// deletion sequence so concurrent `launch` / `slot` / `reap` callers cannot
/// intrude after idle verification completes.
struct UninstallIdleGuard {
    root_pin: Option<File>,
    slots_pin: Option<File>,
    maintenance_lock: Option<(PathBuf, File)>,
    slot_locks: Vec<(PathBuf, File)>,
    run_locks: Vec<(PathBuf, File)>,
}

fn is_uninstall_slot_lock_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("run-") || lower.starts_with("slot-")) && lower.ends_with(".lock")
}

fn acquire_uninstall_idle_guard(path: &Path) -> io::Result<UninstallIdleGuard> {
    probe_root_deletable(path)?;
    let root_pin = pin_dir(path)?;
    let mut slots_pin = None;
    let mut maintenance_lock = None;
    let mut slot_locks = Vec::new();
    let mut run_locks = Vec::new();

    let slots_dir = path.join("slots");
    match fs::symlink_metadata(&slots_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
        Ok(meta) => {
            if !meta.is_dir() || snapshot::link(&meta) {
                return Err(io::Error::other("unsafe sandbox slots directory"));
            }
            slots_pin = Some(pin_dir(&slots_dir)?);
            let maint_path = slots_dir.join("maintenance.lock");
            let maint = open_or_create_lock_nofollow(&maint_path)?;
            if !FileExt::try_lock_exclusive(&maint)? {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "sandbox maintenance lock is busy",
                ));
            }
            maintenance_lock = Some((maint_path, maint));

            for entry in fs::read_dir(&slots_dir)? {
                let entry = entry?;
                let entry_path = entry.path();
                let entry_meta = match fs::symlink_metadata(&entry_path) {
                    Ok(meta) => meta,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "sandbox has an active slot lock",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                if snapshot::link(&entry_meta) {
                    return Err(io::Error::other("unsafe reparse point in sandbox slots"));
                }
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if name_str.eq_ignore_ascii_case("maintenance.lock")
                    || !is_uninstall_slot_lock_name(name_str)
                {
                    continue;
                }
                if !entry_meta.is_file() {
                    return Err(io::Error::other("invalid lock file"));
                }
                let slot_file = match open_existing_lock_nofollow(&entry_path) {
                    Ok(Some(file)) => file,
                    Ok(None) => continue,
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "sandbox has an active slot lock",
                        ));
                    }
                    Err(e) => return Err(e),
                };
                if !FileExt::try_lock_exclusive(&slot_file)? {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "sandbox has an active slot lock",
                    ));
                }
                slot_locks.push((entry_path, slot_file));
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
                if sub_meta.is_dir() {
                    let run_lock_path = sub.join("run.lock");
                    if let Some(run_lock) = open_existing_lock_nofollow(&run_lock_path)? {
                        if !FileExt::try_lock_exclusive(&run_lock)? {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "sandbox has an active run lock",
                            ));
                        }
                        run_locks.push((run_lock_path, run_lock));
                    }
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

    Ok(UninstallIdleGuard {
        root_pin: Some(root_pin),
        slots_pin,
        maintenance_lock,
        slot_locks,
        run_locks,
    })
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
fn remove_file_nofollow(file_path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(file_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(meta) => {
            if snapshot::link(&meta) {
                // Unlink the reparse point itself; never traverse into its target.
                return retry_io(|| {
                    fs::remove_dir(file_path).or_else(|_| fs::remove_file(file_path))
                });
            }
            if meta.permissions().readonly() {
                let mut perms = meta.permissions();
                perms.set_readonly(false);
                let _ = fs::set_permissions(file_path, perms);
            }
        }
    }
    retry_io(|| fs::remove_file(file_path))
}

fn remove_entry_nofollow(target: &Path, depth: usize) -> io::Result<()> {
    if depth > 128 {
        return Err(io::Error::other("sandbox directory nesting limit"));
    }
    let meta = match fs::symlink_metadata(target) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if snapshot::link(&meta) {
        // Unlink the reparse point itself; never traverse into its target.
        retry_io(|| fs::remove_dir(target).or_else(|_| fs::remove_file(target)))
    } else if meta.is_dir() {
        for entry in fs::read_dir(target)? {
            let entry = entry?;
            remove_entry_nofollow(&entry.path(), depth + 1)?;
        }
        retry_io(|| fs::remove_dir(target))
    } else {
        remove_file_nofollow(target)
    }
}

/// Remove the sandbox root in a fixed fail-closed, retry-safe order while
/// keeping `maintenance.lock` and all existing slot lock handles exclusively held:
/// `work/` -> `bin/` -> `home/` -> other non-protected items -> `slots/` ->
/// `.kopiaignore` -> `.vyane-agy-appcontainer` -> empty root directory.
fn remove_sandbox_root_ordered(path: &Path, guard: &mut UninstallIdleGuard) -> io::Result<()> {
    // 1. `work/` (clearing each run directory before closing its held `run.lock`).
    let work_dir = path.join("work");
    match fs::symlink_metadata(&work_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            guard.run_locks.clear();
        }
        Err(e) => return Err(e),
        Ok(meta) if snapshot::link(&meta) || !meta.is_dir() => {
            guard.run_locks.clear();
            remove_entry_nofollow(&work_dir, 1)?;
        }
        Ok(_) => {
            for entry in fs::read_dir(&work_dir)? {
                let sub = entry?.path();
                let sub_lock_path = sub.join("run.lock");
                if let Some(pos) = guard
                    .run_locks
                    .iter()
                    .position(|(locked_path, _)| *locked_path == sub_lock_path)
                {
                    for child in fs::read_dir(&sub)? {
                        let child = child?;
                        if child.file_name() == "run.lock" {
                            continue;
                        }
                        remove_entry_nofollow(&child.path(), 2)?;
                    }
                    let (locked_path, locked_file) = guard.run_locks.swap_remove(pos);
                    let _ = fs::remove_file(&locked_path);
                    drop(locked_file);
                    remove_file_nofollow(&locked_path)?;
                    retry_io(|| fs::remove_dir(&sub))?;
                } else {
                    remove_entry_nofollow(&sub, 2)?;
                }
            }
            guard.run_locks.clear();
            retry_io(|| fs::remove_dir(&work_dir))?;
        }
    }

    // 2. `bin/` (while `maintenance.lock` and all existing slot locks remain held).
    remove_entry_nofollow(&path.join("bin"), 1)?;

    // 3. `home/` (while `.kopiaignore` still protects credentials from backup).
    remove_entry_nofollow(&path.join("home"), 1)?;

    // 4. Any other non-protected entries except `slots`, `.kopiaignore`, and `MARKER`.
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let fname = entry.file_name();
        if fname == "slots" || fname == ".kopiaignore" || fname == MARKER {
            continue;
        }
        remove_entry_nofollow(&entry.path(), 1)?;
    }

    // 5. `slots/` (dismantle held slot and maintenance lock files last among directories).
    let slots_dir = path.join("slots");
    match fs::symlink_metadata(&slots_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            guard.slot_locks.clear();
            guard.maintenance_lock = None;
            guard.slots_pin = None;
        }
        Err(e) => return Err(e),
        Ok(meta) if snapshot::link(&meta) || !meta.is_dir() => {
            guard.slot_locks.clear();
            guard.maintenance_lock = None;
            guard.slots_pin = None;
            remove_entry_nofollow(&slots_dir, 1)?;
        }
        Ok(_) => {
            for entry in fs::read_dir(&slots_dir)? {
                let entry = entry?;
                let fname = entry.file_name();
                let is_held_lock = fname
                    .to_string_lossy()
                    .eq_ignore_ascii_case("maintenance.lock")
                    || guard
                        .slot_locks
                        .iter()
                        .any(|(slot_path, _)| slot_path.file_name() == Some(fname.as_os_str()));
                if !is_held_lock {
                    remove_entry_nofollow(&entry.path(), 2)?;
                }
            }
            for (slot_path, slot_file) in guard.slot_locks.drain(..) {
                let _ = fs::remove_file(&slot_path);
                drop(slot_file);
                remove_file_nofollow(&slot_path)?;
            }
            if let Some((maint_path, maint_file)) = guard.maintenance_lock.take() {
                let _ = fs::remove_file(&maint_path);
                drop(maint_file);
                remove_file_nofollow(&maint_path)?;
            }
            drop(guard.slots_pin.take());
            retry_io(|| fs::remove_dir(&slots_dir))?;
        }
    }

    for runtime_dir in ["work", "bin", "home", "slots"] {
        if fs::symlink_metadata(path.join(runtime_dir)).is_ok() {
            return Err(io::Error::other(
                "refusing to remove sandbox protection files while runtime directories remain",
            ));
        }
    }

    // 6. `.kopiaignore` (removed only after `home/` is completely gone).
    remove_entry_nofollow(&path.join(".kopiaignore"), 1)?;

    // 7. `.vyane-agy-appcontainer` marker (removed last so any earlier failure stays retryable).
    remove_entry_nofollow(&path.join(MARKER), 1)?;

    // 8. Empty sandbox root directory.
    drop(guard.root_pin.take());
    retry_io(|| fs::remove_dir(path))?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(io::Error::other("sandbox root still exists after removal"));
    }
    Ok(())
}

/// Fail-closed uninstall: verifies `.vyane-agy-appcontainer` marker, 4-principal
/// protected DACL/owner, and zero active locks/processes before removing the
/// sandbox root in retry-safe order and unregistering the validated AppContainer
/// profile. Idempotent only when both the root directory and profile are absent.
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
    let sid = Sid::derive(name)?;

    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if sid.registered()? {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "sandbox root {} does not exist; refusing to unregister active AppContainer profile without verifying root and lock state",
                        path.display()
                    ),
                ));
            }
            return Ok(UninstallOutcome {
                profile_deleted: false,
                root_removed: false,
            });
        }
        Err(e) => return Err(e),
        Ok(meta) => {
            if snapshot::link(&meta) || !meta.is_dir() {
                return Err(io::Error::other(
                    "refusing to uninstall non-directory or reparse-point sandbox root",
                ));
            }
        }
    }

    // Refuse unmarked or forged directories before touching any files, locks, or profile.
    let marker_path = path.join(MARKER);
    let marker = open_file(&marker_path).map_err(|_| {
        io::Error::other("refusing to uninstall directory without .vyane-agy-appcontainer marker")
    })?;
    let ro = ReadOnly {
        dir: Acl::filesystem(&sid, false, true)?,
        file: Acl::filesystem(&sid, false, false)?,
    };
    {
        let check_pin = pin_dir(path)?;
        ro.dir.validate(&check_pin)?;
    }
    ro.file.validate(&marker)?;
    drop(marker);

    let mut idle_guard = acquire_uninstall_idle_guard(path)?;
    remove_sandbox_root_ordered(path, &mut idle_guard)?;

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
        root_removed: true,
    })
}

pub(crate) struct Active {
    pub(crate) process: sys::Process,
    _run: Option<Run>,
    _slot: SlotGuard,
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
    let work = path.join("work");
    let guard = Maintenance::acquire(&locks)?;
    guard.reap(&work)?;
    let slot = guard.slot()?;
    let (args, run) = if let Some(spec) = spec {
        let run = guard.start(&work, |p| root.ro.dir.mkdir(p))?;
        drop(guard);
        let mut hidden = spec.hide_paths.to_vec();
        hidden.push(path.to_owned());
        Snapshot::new(spec.workspace, &hidden)?.copy(&run.path, &root.ro)?;
        let args = policy::launch_args(spec.args, &run.path);
        (args, Some(run))
    } else {
        drop(guard);
        (Vec::new(), None)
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
