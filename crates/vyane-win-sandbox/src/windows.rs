use crate::{
    policy::Stamp,
    slots::{Maintenance, Run},
    snapshot::Snapshot,
    sys_windows::{self as sys, Acl, ReadOnly, Sid, open_file, pin_dir},
    *,
};
use std::{
    fs::{self, File},
    io::{Read, Seek, Write},
};

const PROFILE: &str = "vyane.agy";
const MARKER: &str = ".vyane-agy-appcontainer";

struct Root<'a> {
    path: &'a Path,
    sid: Sid,
    ro: ReadOnly,
    pins: Vec<File>,
}

impl<'a> Root<'a> {
    fn open(path: &'a Path, name: &str, initialize: bool) -> io::Result<Option<Self>> {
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

pub fn status(path: &Path) -> io::Result<Status> {
    inspect(path, PROFILE)
}
fn inspect(path: &Path, name: &str) -> io::Result<Status> {
    match Root::open(path, name, false)? {
        None => Ok(Status {
            registered: Sid::derive(name)?.registered()?,
            ..Default::default()
        }),
        Some(root) => root.inspect(),
    }
}

pub fn reap_stale_sandboxes(path: &Path) -> io::Result<usize> {
    let Some(_root) = Root::open(path, PROFILE, false)? else {
        return Ok(0);
    };
    Maintenance::acquire(&path.join("slots"))?.reap(&path.join("work"))
}

pub(crate) struct Active {
    pub(crate) process: sys::Process,
    _run: Option<Run>,
    _slot: File,
    _pins: Vec<File>,
}

/// Explicit interactive initialization. The parent of root must already exist.
pub fn login(path: &Path, executable: &Path) -> io::Result<Child> {
    launch(path, PROFILE, executable, None)
}

pub fn run_in_appcontainer(spec: &AppContainerSpec<'_>) -> io::Result<Child> {
    launch(spec.root, PROFILE, spec.executable, Some(spec))
}

fn launch(
    path: &Path,
    name: &str,
    exe: &Path,
    spec: Option<&AppContainerSpec<'_>>,
) -> io::Result<Child> {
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
