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

#[test]
fn registration_and_login_checks_are_read_only() -> io::Result<()> {
    let f = Fixture::new()?;
    let status = inspect(&f.path, &f.name)?;
    assert!(!status.available() && !status.registered);
    for mode in [Sandbox::ReadOnly, Sandbox::Write, Sandbox::Full] {
        assert!(f.launch(mode).is_err());
    }
    assert!(!f.path.exists() && !Sid::derive(&f.name)?.registered()?);
    f.init()?;
    assert!(inspect(&f.path, &f.name)?.backup_exclusions);
    assert!(f.launch(Sandbox::ReadOnly).is_err());
    assert_eq!(fs::read_dir(f.path.join("slots"))?.count(), 0);
    fs::remove_file(f.path.join(".kopiaignore"))?;
    assert!(!inspect(&f.path, &f.name)?.backup_exclusions);
    Ok(())
}

#[test]
fn refuses_unmarked_and_extra_principals_without_repair() -> io::Result<()> {
    let f = Fixture::new()?;
    f.init()?;
    fs::remove_file(f.path.join(MARKER))?;
    let before = descriptor(&f.path)?;
    assert!(Root::open(&f.path, &f.name, true).is_err());
    assert_eq!(before, descriptor(&f.path)?);
    assert!(!f.path.join(MARKER).exists());
    for extra in ["WD", "S-1-15-2-1"] {
        let path = f.temp.path().join(extra);
        let sid = Sid::derive(&f.name)?;
        poisoned(&path, &sid, extra)?;
        let before = descriptor(&path)?;
        File::create(path.join(MARKER))?;
        assert!(Root::open(&path, &f.name, true).is_err());
        assert_eq!(before, descriptor(&path)?);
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
