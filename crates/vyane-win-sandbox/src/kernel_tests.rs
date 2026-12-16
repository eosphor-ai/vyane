use super::*;
use crate::sys_windows::probes::*;
use std::{
    env,
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::Command,
    thread::sleep,
    time::Instant,
};

struct Fixture {
    temp: tempfile::TempDir,
    name: String,
    path: PathBuf,
    src: PathBuf,
    exe: PathBuf,
}
impl Fixture {
    fn new() -> io::Result<Self> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("ac");
        let src = temp.path().join("src");
        fs::create_dir(&src)?;
        let name = format!("vyane.agy.test.{}", uuid::Uuid::now_v7());
        let exe = env::current_exe()?;
        assert!(!Sid::derive(&name)?.registered()?);
        Ok(Self {
            temp,
            name,
            path,
            src,
            exe,
        })
    }
    fn init(&self) -> io::Result<()> {
        Root::open(&self.path, &self.name, true)?;
        assert!(inspect(&self.path, &self.name)?.registered);
        Ok(())
    }
    fn launch(&self, level: Sandbox) -> io::Result<Child> {
        let args = [
            "--exact",
            "windows::kernel_tests::probe",
            "--nocapture",
            "--",
        ]
        .map(OsString::from);
        let spec = AppContainerSpec {
            root: &self.path,
            executable: &self.exe,
            workspace: &self.src,
            hide_paths: &[],
            args: &args,
            sandbox: level,
        };
        launch(&self.path, &self.name, &self.exe, Some(&spec))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        cleanup(&self.name).expect("delete and verify throwaway profile");
        fs::remove_dir_all(self.temp.path()).expect("remove fixture");
    }
}

const ACL_REJECTED: &str = "unexpected sandbox owner, protected DACL or integrity label";

fn refused(result: io::Result<Child>) -> io::Error {
    match result {
        Ok(_) => panic!("launch must be refused"),
        Err(e) => e,
    }
}

#[test]
fn registration_and_login_checks_are_read_only() -> io::Result<()> {
    let f = Fixture::new()?;
    let status = inspect(&f.path, &f.name)?;
    assert!(!status.available() && !status.registered);
    // Only read-only reaches the (absent) root. Write and Full are refused
    // before any lookup, not merely because the root does not exist yet.
    assert_eq!(
        refused(f.launch(Sandbox::ReadOnly)).kind(),
        io::ErrorKind::NotFound
    );
    for mode in [Sandbox::Write, Sandbox::Full] {
        assert_eq!(refused(f.launch(mode)).kind(), io::ErrorKind::Unsupported);
    }
    assert!(!f.path.exists() && !Sid::derive(&f.name)?.registered()?);
    f.init()?;
    assert!(inspect(&f.path, &f.name)?.backup_exclusions);
    assert_eq!(
        refused(f.launch(Sandbox::ReadOnly)).to_string(),
        "sandbox requires login or maintenance"
    );
    assert_eq!(fs::read_dir(f.path.join("slots"))?.count(), 0);
    fs::remove_file(f.path.join(".kopiaignore"))?;
    assert!(!inspect(&f.path, &f.name)?.backup_exclusions);
    Ok(())
}

#[test]
fn ready_root_still_refuses_write_and_full() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;
    File::create(f.path.join("home/authstore.enc"))?;
    let status = inspect(&f.path, &f.name)?;
    assert!(status.available() && status.backup_exclusions);
    for mode in [Sandbox::Write, Sandbox::Full] {
        assert_eq!(refused(f.launch(mode)).kind(), io::ErrorKind::Unsupported);
    }
    // Refused before a slot, run directory or staged image is touched.
    assert_eq!(fs::read_dir(f.path.join("slots"))?.count(), 0);
    assert_eq!(fs::read_dir(f.path.join("work"))?.count(), 0);
    assert_eq!(fs::read_dir(f.path.join("bin"))?.count(), 0);
    Ok(())
}

#[test]
fn login_store_detection_recognizes_unified_store_and_ignores_auxiliary_files() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;

    let cli_dir = f.path.join("home/.gemini/antigravity-cli");
    let scope_dir = f.path.join("home/AppData/Roaming/antigravity");
    fs::create_dir_all(&cli_dir)?;
    fs::create_dir_all(&scope_dir)?;

    // Auxiliary metadata/session files alone must not satisfy login_store_present.
    File::create(cli_dir.join("antigravity-oauth-token-unified-session"))?;
    fs::write(scope_dir.join("credential-user-scope"), b"user-scope")?;

    let aux_status = inspect(&f.path, &f.name)?;
    assert!(!aux_status.login_store_present);
    assert!(!aux_status.available());
    let aux_diag = diagnose_with_profile(&f.path, &f.name)?;
    assert!(!aux_diag.status.login_store_present);
    assert!(!aux_diag.status.available());
    assert_eq!(aux_diag.token_leak_hits, 0);
    assert_eq!(
        refused(f.launch(Sandbox::ReadOnly)).to_string(),
        "sandbox requires login or maintenance"
    );

    // Unified OAuth store satisfies readiness and must never be opened for log scanning.
    let unified_store = cli_dir.join("antigravity-oauth-token-unified");
    fs::write(
        &unified_store,
        b"ya29.synthetic-unified-store-must-never-be-counted 1//0synthetic",
    )?;
    let unified_status = inspect(&f.path, &f.name)?;
    assert!(unified_status.login_store_present);
    assert!(unified_status.available());
    let unified_diag = diagnose_with_profile(&f.path, &f.name)?;
    assert!(unified_diag.status.login_store_present);
    assert!(unified_diag.status.available());
    assert!(unified_diag.sddl_valid);
    assert_eq!(unified_diag.token_leak_hits, 0);

    // Case-variant unified filename is also recognized; removing it falls back to false.
    fs::remove_file(&unified_store)?;
    let mixed_case_store = cli_dir.join("Antigravity-OAuth-Token-Unified");
    File::create(&mixed_case_store)?;
    let mixed_status = inspect(&f.path, &f.name)?;
    assert!(mixed_status.login_store_present);
    assert!(mixed_status.available());
    fs::remove_file(&mixed_case_store)?;
    let cleared_status = inspect(&f.path, &f.name)?;
    assert!(!cleared_status.login_store_present);
    assert!(!cleared_status.available());

    // Legacy store filenames remain supported (including empty files).
    let legacy_store = cli_dir.join("antigravity-oauth-token");
    File::create(&legacy_store)?;
    let legacy_status = inspect(&f.path, &f.name)?;
    assert!(legacy_status.login_store_present);
    assert!(legacy_status.available());
    fs::remove_file(&legacy_store)?;

    let authstore = f.path.join("home/authstore.enc");
    File::create(&authstore)?;
    let authstore_status = inspect(&f.path, &f.name)?;
    assert!(authstore_status.login_store_present);
    assert!(authstore_status.available());
    Ok(())
}

/// A complete initialized layout under `path`, every ACL valid except where
/// `poison` names a directory ("" for the root) and the ACL to use for it.
fn layout(path: &Path, sid: &Sid, poison: Option<(&str, &Acl)>) -> io::Result<()> {
    let ro_dir = Acl::filesystem(sid, false, true)?;
    let ro_file = Acl::filesystem(sid, false, false)?;
    let home = Acl::filesystem(sid, true, true)?;
    fn acl<'a>(poison: Option<(&str, &'a Acl)>, dir: &str, valid: &'a Acl) -> &'a Acl {
        match poison {
            Some((target, bad)) if target == dir => bad,
            _ => valid,
        }
    }
    let acl = |dir, valid| acl(poison, dir, valid);
    acl("", &ro_dir).mkdir(path)?;
    policy::write_ignore(ro_file.create(&path.join(".kopiaignore"))?)?;
    for dir in ["bin", "work", "slots"] {
        acl(dir, &ro_dir).mkdir(&path.join(dir))?;
    }
    acl("home", &home).mkdir(&path.join("home"))?;
    ro_file.create(&path.join(MARKER))?.write_all(b"vyane\n")?;
    Ok(())
}

#[test]
fn refuses_unmarked_and_extra_principals_without_repair() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;
    fs::remove_file(f.path.join(MARKER))?;
    let before = descriptor(&f.path)?;
    assert_eq!(
        Root::open(&f.path, &f.name, true)
            .err()
            .expect("unmarked")
            .kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(before, descriptor(&f.path)?);
    assert!(!f.path.join(MARKER).exists());

    let sid = Sid::derive(&f.name)?;
    // Control: the layout helper alone produces a root that opens, so each
    // refusal below comes from the single poisoned ACL and nothing missing.
    let control = f.temp.path().join("control");
    layout(&control, &sid, None)?;
    assert!(Root::open(&control, &f.name, true)?.is_some());

    for (dir, extra) in [
        ("", "WD"),
        ("", "S-1-15-2-1"),
        ("", "inherit"),
        ("bin", "WD"),
        ("work", "S-1-15-2-1"),
    ] {
        let path = f.temp.path().join(format!("{dir}-{extra}"));
        layout(&path, &sid, Some((dir, &poisoned(&sid, extra)?)))?;
        let target = path.join(dir);
        let before = descriptor(&target)?;
        let err = Root::open(&path, &f.name, true)
            .err()
            .unwrap_or_else(|| panic!("{dir:?} with {extra} must be refused"));
        assert_eq!(err.kind(), io::ErrorKind::Other, "{dir:?} {extra}: {err}");
        assert_eq!(err.to_string(), ACL_REJECTED, "{dir:?} {extra}");
        assert_eq!(before, descriptor(&target)?);
    }
    Ok(())
}

// Re-exec this test binary as the staged image. On the host the two entry
// points are inert. No installed CLI, account, network or interactive UI.
fn staged() -> bool {
    env::current_exe().is_ok_and(|p| p.ends_with("agy.exe"))
}

#[test]
fn probe() -> io::Result<()> {
    if !staged() {
        return Ok(());
    }
    let home = PathBuf::from(env::var_os("HOME").expect("redirected"));

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let (handle, sentinel) = line.trim_end().split_once(' ').expect("probe input");

    if handle != "files" {
        fs::write(home.join("attempt"), b"ReadFile")?;
        report_read_error(handle.parse().expect("handle"));
    }
    let argv: Vec<OsString> = env::args_os().skip(1).collect();
    assert!(
        !argv.iter().any(|arg| arg == "--workspace"),
        "sandboxed child must never receive --workspace: {argv:?}"
    );
    let cwd = env::current_dir()?;
    let add_dir_positions: Vec<usize> = argv
        .iter()
        .enumerate()
        .filter_map(|(idx, arg)| (arg == SNAPSHOT_DIR_ARG).then_some(idx))
        .collect();
    assert_eq!(
        add_dir_positions.len(),
        1,
        "sandboxed child must receive exactly one --add-dir flag: {argv:?}"
    );
    let dir_idx = add_dir_positions[0] + 1;
    assert_eq!(
        argv.get(dir_idx).map(PathBuf::from).as_deref(),
        Some(cwd.as_path()),
        "sandboxed child --add-dir value must point at snapshot cwd: {argv:?}"
    );
    assert_eq!(
        argv.len(),
        dir_idx + 1,
        "--add-dir <snapshot_dir> must be the final pair appended by the launcher: {argv:?}"
    );
    assert_eq!(
        fs::read(sentinel)
            .expect_err("private host file")
            .raw_os_error(),
        Some(5)
    );
    assert_eq!(fs::read("public")?, b"fixture");
    for name in [".ENV", "AUTH.JSON", "junction", "HiddenToken"] {
        assert!(!Path::new(name).try_exists()?);
    }
    for path in [
        PathBuf::from("public"),
        PathBuf::from("create"),
        home.join("../bin/create"),
    ] {
        assert_eq!(
            fs::write(path, b"x").expect_err("read-only").raw_os_error(),
            Some(5)
        );
    }
    fs::write(home.join("state"), b"saved")?;
    assert_eq!(fs::read(home.join("state"))?, b"saved");
    assert_eq!(env::var("NO_PROXY").as_deref(), Ok("*"));

    let desk = desktop()?;
    assert!(desk.starts_with("vyane-ac-"));
    fs::write(home.join("parent"), desk)?;

    let mut child = Command::new(env::current_exe()?)
        .args([
            "--exact",
            "windows::kernel_tests::grandchild",
            "--nocapture",
        ])
        .creation_flags(0x08000000)
        .spawn()?;
    child.wait()?;
    Ok(())
}

#[test]
fn grandchild() -> io::Result<()> {
    if !staged() {
        return Ok(());
    }
    let home = PathBuf::from(env::var_os("HOME").expect("redirected"));

    let desk = desktop()?;
    assert_eq!(desk, fs::read_to_string(home.join("parent"))?);
    fs::write(home.join("ready"), std::process::id().to_string())?;
    sleep(Duration::from_secs(30));
    Ok(())
}

#[test]
fn real_process_files_handles_desktop_and_job() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;
    let home = f.path.join("home");
    File::create(home.join("authstore.enc"))?;
    for name in ["public", ".ENV", "AUTH.JSON", "HiddenToken"] {
        fs::write(f.src.join(name), b"fixture")?;
    }
    let private = f.temp.path().join("private");
    fs::create_dir(&private)?;
    let sentinel = private.join("sentinel");
    fs::write(&sentinel, b"private")?;
    assert!(
        Command::new("cmd.exe")
            .creation_flags(0x08000000)
            .args(["/d", "/c", "mklink", "/J"])
            .arg(f.src.join("junction"))
            .arg(&private)
            .output()?
            .status
            .success()
    );
    let secret = inheritable(&File::open(&sentinel)?)?;
    let mut probe = f.launch(Sandbox::ReadOnly)?;
    writeln!(
        probe.stdin.take().expect("stdin"),
        "{} check",
        secret.as_raw_handle() as usize
    )?;
    let code = probe.wait(Duration::from_secs(15))?;
    assert_eq!(fs::read(home.join("attempt"))?, b"ReadFile");
    assert_eq!(code, windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE);
    drop(secret);
    let mut child = f.launch(Sandbox::ReadOnly)?;
    let mut tx = child.stdin.take().expect("stdin");
    writeln!(tx, "files {}", sentinel.display())?;
    drop(tx);
    let start = Instant::now();
    let pid = loop {
        if let Ok(text) = fs::read_to_string(home.join("ready"))
            && let Ok(pid) = text.parse::<u32>()
        {
            break pid;
        }
        if let Ok(code) = child.inner.process.wait(Duration::from_millis(10)) {
            let mut log = String::new();
            child
                .stdout
                .take()
                .expect("stdout")
                .read_to_string(&mut log)?;
            child
                .stderr
                .take()
                .expect("stderr")
                .read_to_string(&mut log)?;
            panic!("probe exited {code:#x}: {log}");
        }
        assert!(start.elapsed() < Duration::from_secs(15), "probe timeout");
    };
    let grandchild = observe(pid)?;
    assert!(!exited(&grandchild, 0));
    let name = fs::read_to_string(home.join("parent"))?;
    assert!(desktop_exists(&name)?);
    assert!(sys::image_busy(&f.path.join("bin/agy.exe"))?);
    assert_eq!(fs::read(home.join("state"))?, b"saved");
    let stamp = f.path.join("bin/agy.exe.source");
    fs::write(&stamp, b"stale")?;
    let root = Root::open(&f.path, &f.name, false)?.expect("initialized");
    assert!(root.stage(&f.exe).is_err());
    assert_eq!(fs::read(&stamp)?, b"stale");
    let start = Instant::now();
    drop(child);
    assert!(exited(&grandchild, 500));
    assert!(start.elapsed() < Duration::from_millis(500));
    while desktop_exists(&name)? && start.elapsed() < Duration::from_secs(2) {
        sleep(Duration::from_millis(10));
    }
    assert!(!desktop_exists(&name)?);
    root.stage(&f.exe)?;
    assert_ne!(fs::read(&stamp)?, b"stale");
    assert_eq!(fs::read_dir(f.path.join("work"))?.count(), 0);
    Ok(())
}

#[test]
fn uninstall_and_diagnose_enforce_marker_locks_allowlist_and_idempotency() -> io::Result<()> {
    let f = Fixture::new()?;

    // Uninitialized diagnose and idempotent uninstall create nothing.
    let uninit = diagnose_with_profile(&f.path, &f.name)?;
    assert!(!uninit.status.initialized && !uninit.status.registered && !uninit.sddl_valid);
    assert_eq!(uninit.orphan_workdirs, 0);
    assert_eq!(uninit.token_leak_hits, 0);
    assert!(uninit.error.is_none());
    assert!(!f.path.exists());

    let absent_uninstall = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        absent_uninstall,
        UninstallOutcome {
            profile_deleted: false,
            root_removed: false,
        }
    );
    assert!(!f.path.exists());

    // Arbitrary profile names are rejected before any filesystem or registry touch.
    let plain_dir = f.temp.path().join("plain-user-dir");
    fs::create_dir(&plain_dir)?;
    fs::write(plain_dir.join("keep.txt"), b"important")?;
    assert_eq!(
        uninstall_with_profile(&plain_dir, "Microsoft.NotVyane")
            .expect_err("reject non-vyane profile")
            .kind(),
        io::ErrorKind::InvalidInput
    );

    // Initialize the throwaway test profile, then verify unmarked directory refusal
    // neither deletes plain_dir nor unregisters the profile.
    f.init()?;
    let unmarked_err =
        uninstall_with_profile(&plain_dir, &f.name).expect_err("refuse unmarked directory");
    assert!(
        unmarked_err.to_string().contains(MARKER),
        "unexpected error: {unmarked_err}"
    );
    assert_eq!(fs::read(plain_dir.join("keep.txt"))?, b"important");
    assert!(Sid::derive(&f.name)?.registered()?);

    // Populate credential store (must never be read for token leaks), a log with
    // synthetic prefixes, and a stale unlocked UUID workdir.
    File::create(f.path.join("home").join("authstore.enc"))?
        .write_all(b"ya29.must-never-be-counted-in-store")?;
    fs::write(
        f.path.join("home").join("session.log"),
        b"trace ya29.synthetic and 1//0refresh\n",
    )?;
    let stale_work = f.path.join("work").join(uuid::Uuid::now_v7().to_string());
    fs::create_dir(&stale_work)?;

    let diag = diagnose_with_profile(&f.path, &f.name)?;
    assert!(diag.status.available());
    assert!(diag.sddl_valid);
    assert_eq!(diag.orphan_workdirs, 1);
    assert_eq!(diag.token_leak_hits, 2);
    // Read-only diagnose must not remove stale_work or create maintenance.lock.
    assert!(stale_work.exists());
    assert!(!f.path.join("slots").join("maintenance.lock").exists());

    // Active slot lock blocks uninstall before deleting root or unregistering profile.
    let held_slot = slots::slot(&f.path.join("slots"))?;
    let busy_err = uninstall_with_profile(&f.path, &f.name).expect_err("refuse busy slot");
    assert_eq!(busy_err.kind(), io::ErrorKind::WouldBlock);
    assert!(f.path.exists() && Sid::derive(&f.name)?.registered()?);
    drop(held_slot);

    // Junction inside home must be unlinked without deleting target contents.
    let external_target = f.temp.path().join("external-target");
    fs::create_dir(&external_target)?;
    fs::write(external_target.join("survive.txt"), b"safe")?;
    assert!(
        Command::new("cmd.exe")
            .creation_flags(0x08000000)
            .args(["/d", "/c", "mklink", "/J"])
            .arg(f.path.join("home").join("link-out"))
            .arg(&external_target)
            .output()?
            .status
            .success()
    );

    let removed = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        removed,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    assert!(!f.path.exists());
    assert!(!Sid::derive(&f.name)?.registered()?);
    assert_eq!(fs::read(external_target.join("survive.txt"))?, b"safe");

    // Second uninstall is idempotent.
    let again = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        again,
        UninstallOutcome {
            profile_deleted: false,
            root_removed: false,
        }
    );
    Ok(())
}

#[test]
fn uninstall_midway_failure_preserves_marker_kopiaignore_and_retries_cleanly() -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    let f = Fixture::new()?;
    f.init()?;
    fs::write(
        f.path.join("home").join("authstore.enc"),
        b"synthetic-oauth-store",
    )?;
    {
        let root = Root::open(&f.path, &f.name, false)?.expect("initialized root");
        root.stage(&f.exe)?;
    }

    // Hold `bin/agy.exe` with FILE_SHARE_READ only (no FILE_SHARE_DELETE),
    // simulating antivirus/indexer or concurrent handle contention mid-uninstall.
    let held_image = fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(f.path.join("bin").join("agy.exe"))?;

    let err = uninstall_with_profile(&f.path, &f.name)
        .expect_err("locked staged image must abort uninstall fail-closed");
    let _ = err;

    // Root, marker, backup exclusion, credentials, and profile registration must all remain intact.
    assert!(f.path.exists(), "sandbox root must remain present");
    assert!(
        f.path.join(MARKER).exists(),
        "marker must survive partial uninstall failure so retry remains possible"
    );
    assert!(
        f.path.join(".kopiaignore").exists(),
        ".kopiaignore must survive partial uninstall failure so home/ stays excluded from backups"
    );
    assert_eq!(
        fs::read(f.path.join("home").join("authstore.enc"))?,
        b"synthetic-oauth-store"
    );
    assert!(
        Sid::derive(&f.name)?.registered()?,
        "AppContainer profile must remain registered when directory deletion fails"
    );

    // Releasing the handle allows a retry of `uninstall_with_profile` to succeed cleanly.
    drop(held_image);
    let retried = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        retried,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    assert!(!f.path.exists());
    assert!(!Sid::derive(&f.name)?.registered()?);
    Ok(())
}

#[test]
fn uninstall_holds_maintenance_and_all_slot_locks_throughout_deletion_phase() -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    let f = Fixture::new()?;
    f.init()?;
    fs::write(f.path.join("home").join("authstore.enc"), b"synthetic")?;
    let stale_run = f.path.join("work").join(uuid::Uuid::now_v7().to_string());
    fs::create_dir(&stale_run)?;
    fs::write(stale_run.join("run.lock"), b"")?;
    fs::write(stale_run.join("payload.txt"), b"stale")?;
    {
        let root = Root::open(&f.path, &f.name, false)?.expect("initialized root");
        root.stage(&f.exe)?;
    }

    // Hold `bin/agy.exe` without FILE_SHARE_DELETE so `uninstall_with_profile`
    // enters the deletion phase and blocks ~520ms inside `retry_io` on `bin/agy.exe`.
    let held_image = fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(f.path.join("bin").join("agy.exe"))?;

    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| -> io::Result<()> {
        let worker = scope.spawn(|| {
            let res = uninstall_with_profile(&f.path, &f.name);
            finished.store(true, Ordering::Release);
            res
        });

        let start = Instant::now();
        while f.path.join("work").exists() && f.path.join(".kopiaignore").exists() {
            assert!(
                !finished.load(Ordering::Acquire),
                "uninstall finished before entering deletion phase"
            );
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "timed out waiting for deletion phase"
            );
            sleep(Duration::from_millis(5));
        }

        assert!(
            !finished.load(Ordering::Acquire),
            "uninstall must still be mid-deletion while retry_io is blocked on bin/agy.exe"
        );

        // Concurrent slot acquisition must fail closed with WouldBlock while
        // uninstall holds maintenance.lock during deletion.
        let slot_err = slots::slot(&f.path.join("slots"))
            .expect_err("slot acquisition must fail closed while uninstall holds maintenance.lock");
        assert_eq!(slot_err.kind(), io::ErrorKind::WouldBlock);

        // Concurrent maintenance lock acquisition must also see the lock held.
        let maint_probe =
            open_existing_lock_nofollow(&f.path.join("slots").join("maintenance.lock"))?
                .expect("maintenance.lock must exist and be held during deletion");
        assert!(
            !FileExt::try_lock_exclusive(&maint_probe)?,
            "maintenance.lock must remain exclusively locked during deletion"
        );
        drop(maint_probe);

        // Concurrent launch attempt must fail closed without spawning or creating work/<uuid>.
        assert!(
            f.launch(Sandbox::ReadOnly).is_err(),
            "concurrent launch must be refused while uninstall deletion is in progress"
        );

        assert!(
            !finished.load(Ordering::Acquire),
            "lock probes must complete while uninstall is still in the deletion phase"
        );

        let res = worker.join().expect("uninstall thread");
        assert!(res.is_err(), "locked bin/agy.exe must fail uninstall");
        Ok(())
    })?;

    drop(held_image);
    let cleaned = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        cleaned,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    assert!(!f.path.exists());
    assert!(!Sid::derive(&f.name)?.registered()?);
    Ok(())
}

#[test]
fn uninstall_missing_root_refuses_when_profile_registered_and_is_idempotent_when_unregistered()
-> io::Result<()> {
    let f = Fixture::new()?;

    // 1. Missing root + unregistered profile -> idempotent success.
    assert_eq!(
        uninstall_with_profile(&f.path, &f.name)?,
        UninstallOutcome {
            profile_deleted: false,
            root_removed: false,
        }
    );

    // 2. Missing root (e.g. mistyped `--root`) + registered profile -> fail-closed refusal!
    f.init()?;
    let mistyped_root = f.temp.path().join("mistyped-nonexistent-root");
    let err = uninstall_with_profile(&mistyped_root, &f.name)
        .expect_err("missing root must not silently unregister an active profile");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(
        Sid::derive(&f.name)?.registered()?,
        "active profile must remain registered after mistyped-root refusal"
    );
    assert!(
        f.path.exists(),
        "real sandbox root must remain untouched after mistyped-root refusal"
    );

    // Clean uninstall against the real root still succeeds.
    let cleaned = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        cleaned,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    Ok(())
}

#[test]
fn uninstall_refuses_forged_marker_directory_without_protected_sandbox_dacl() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;

    // Plain user directory with a manually planted `.vyane-agy-appcontainer` marker
    // (lacking the 4-principal protected AppContainer DACL and low-integrity label).
    let forged = f.temp.path().join("forged-marker-dir");
    fs::create_dir(&forged)?;
    fs::write(forged.join(MARKER), b"vyane\n")?;
    fs::write(forged.join("important.txt"), b"keep-safe")?;

    let err = uninstall_with_profile(&forged, &f.name)
        .expect_err("forged marker directory without protected sandbox DACL must be refused");
    assert_eq!(err.to_string(), ACL_REJECTED);
    assert_eq!(fs::read(forged.join("important.txt"))?, b"keep-safe");
    assert!(forged.join(MARKER).exists());
    assert!(Sid::derive(&f.name)?.registered()?);

    // Directory created with a different AppContainer SID's protected DACL must also be refused.
    let other_name = format!("vyane.agy.test.{}", uuid::Uuid::now_v7());
    let other_sid = Sid::derive(&other_name)?;
    let wrong_sid_dir = f.temp.path().join("wrong-sid-dir");
    layout(&wrong_sid_dir, &other_sid, None)?;
    fs::write(
        wrong_sid_dir.join("home").join("note.txt"),
        b"other-container",
    )?;

    let wrong_err = uninstall_with_profile(&wrong_sid_dir, &f.name)
        .expect_err("sandbox root owned by a different container SID must be refused");
    assert_eq!(wrong_err.to_string(), ACL_REJECTED);
    assert_eq!(
        fs::read(wrong_sid_dir.join("home").join("note.txt"))?,
        b"other-container"
    );
    assert!(Sid::derive(&f.name)?.registered()?);

    let cleaned = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        cleaned,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    Ok(())
}

#[test]
fn uninstall_blocks_on_eighth_concurrent_slot_legacy_slot_and_concurrent_slot_calls()
-> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;
    let slots_dir = f.path.join("slots");

    // 8+ concurrent slots must all succeed simultaneously.
    let mut held = (0..8)
        .map(|_| slots::slot(&slots_dir))
        .collect::<io::Result<Vec<_>>>()?;
    let eighth = held.pop().expect("8th slot");
    drop(held);

    // Holding only the 8th concurrent slot must still block uninstall fail-closed.
    let busy_eighth =
        uninstall_with_profile(&f.path, &f.name).expect_err("8th active slot must block uninstall");
    assert_eq!(busy_eighth.kind(), io::ErrorKind::WouldBlock);
    assert!(f.path.exists() && Sid::derive(&f.name)?.registered()?);
    drop(eighth);

    // Holding a legacy slot-0.lock must also block uninstall fail-closed.
    let legacy_path = slots_dir.join("slot-0.lock");
    let legacy_file = open_or_create_lock_nofollow(&legacy_path)?;
    assert!(FileExt::try_lock_exclusive(&legacy_file)?);
    let busy_legacy = uninstall_with_profile(&f.path, &f.name)
        .expect_err("active legacy slot-0.lock must block uninstall");
    assert_eq!(busy_legacy.kind(), io::ErrorKind::WouldBlock);
    assert!(f.path.exists() && Sid::derive(&f.name)?.registered()?);
    drop(legacy_file);

    // Holding the uninstall idle guard must block concurrent slot acquisition fail-closed.
    let idle_guard = acquire_uninstall_idle_guard(&f.path)?;
    assert_eq!(
        slots::slot(&slots_dir)
            .expect_err("slot acquisition must fail closed while uninstall holds maintenance.lock")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(idle_guard);

    // Reparse point inside slots/ must be rejected fail-closed by uninstall idle guard.
    let external = f.temp.path().join("slots-junction-target");
    fs::create_dir(&external)?;
    let slots_junction = slots_dir.join("run-link.lock");
    assert!(
        Command::new("cmd.exe")
            .creation_flags(0x08000000)
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&slots_junction)
            .arg(&external)
            .output()?
            .status
            .success()
    );
    let link_err = uninstall_with_profile(&f.path, &f.name)
        .expect_err("reparse point inside slots/ must be refused fail-closed");
    assert!(
        link_err.to_string().contains("reparse point"),
        "unexpected error: {link_err}"
    );
    assert!(f.path.exists() && Sid::derive(&f.name)?.registered()?);
    fs::remove_dir(&slots_junction)?;

    // Stale unlocked run-<uuid>.lock files are reaped by reap_stale_sandboxes_with_profile.
    let stale_slot = slots_dir.join(format!("run-{}.lock", uuid::Uuid::now_v7()));
    File::create(&stale_slot)?;
    assert_eq!(reap_stale_sandboxes_with_profile(&f.path, &f.name)?, 0);
    assert!(
        !stale_slot.exists(),
        "stale unlocked run-*.lock must be removed by reap_stale_sandboxes_with_profile"
    );

    // Once idle, uninstall removes the root (including legacy slot-0.lock) and profile cleanly.
    let cleaned = uninstall_with_profile(&f.path, &f.name)?;
    assert_eq!(
        cleaned,
        UninstallOutcome {
            profile_deleted: true,
            root_removed: true,
        }
    );
    assert!(!f.path.exists());
    assert!(!Sid::derive(&f.name)?.registered()?);
    Ok(())
}
