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
