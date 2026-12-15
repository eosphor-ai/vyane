use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

pub(crate) const MAX_FILES: u64 = 50_000;
pub(crate) const MAX_BYTES: u64 = 512 * 1024 * 1024;
const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".terraform",
    "node_modules",
    ".venv",
    "venv",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".ruff_cache",
    ".tox",
    ".nox",
];
const EXCLUDED_FILE_PATTERNS: &[&str] = &[
    ".env*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "*.jks",
    "*.keystore",
    "*.ovpn",
    "id_rsa*",
    "id_ed25519*",
    "id_dsa*",
    "id_ecdsa*",
    "auth.json",
    "credentials.json",
    "*secret*",
    "*token*",
    "*credential*",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    "*.tfstate",
    "*.tfvars",
    "service-account*",
    "authstore.enc",
];

fn excluded(name: &str) -> bool {
    let name = name.to_lowercase();
    EXCLUDED_DIRS.contains(&name.as_str())
        || EXCLUDED_FILE_PATTERNS.iter().any(|pattern| {
            match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
                (Some(inner), Some(_)) => name.contains(inner.trim_end_matches('*')),
                (Some(end), None) => name.ends_with(end),
                (None, Some(start)) => name.starts_with(start),
                _ => name == *pattern,
            }
        })
}

pub(crate) fn link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn folded(path: &Path) -> io::Result<String> {
    let normalized: PathBuf = path.components().collect();
    let name = normalized
        .to_str()
        .ok_or_else(|| io::Error::other("non-Unicode workspace path"))?
        .replace('\\', "/")
        .to_lowercase();
    Ok(name
        .strip_prefix("//?/")
        .unwrap_or(&name)
        .trim_end_matches('/')
        .to_owned())
}

pub(crate) trait Destination {
    fn directory(&self, path: &Path) -> io::Result<()>;
    fn file(&self, path: &Path) -> io::Result<File>;
}

pub(crate) struct Snapshot<'a> {
    root: &'a Path,
    hidden: Vec<String>,
    files: u64,
    bytes: u64,
}

impl<'a> Snapshot<'a> {
    pub(crate) fn new(root: &'a Path, hidden: &[PathBuf]) -> io::Result<Self> {
        let mut paths = Vec::new();
        for path in hidden {
            if path.as_os_str().is_empty()
                || path
                    .components()
                    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            {
                return Err(io::Error::other("invalid hidden path"));
            }
            let full = if path.is_absolute() {
                path.clone()
            } else {
                root.join(path)
            };
            paths.push(folded(&full)?);
        }
        Ok(Self {
            root,
            hidden: paths,
            files: MAX_FILES,
            bytes: MAX_BYTES,
        })
    }

    pub(crate) fn copy(mut self, to: &Path, policy: &impl Destination) -> io::Result<()> {
        let src = self.root;
        #[cfg(windows)]
        let _ancestors = crate::sys_windows::pin_chain(src)?;
        let src_name = folded(src)?;
        if link(&fs::symlink_metadata(src)?)
            || self.hidden.iter().any(|p| {
                src_name == *p || src_name.strip_prefix(p).is_some_and(|s| s.starts_with('/'))
            })
        {
            return Err(io::Error::other("invalid snapshot root"));
        }
        self.walk(src, to, policy, 0)
    }

    fn walk(
        &mut self,
        from: &Path,
        to: &Path,
        policy: &impl Destination,
        depth: usize,
    ) -> io::Result<()> {
        if depth > 96 {
            return Err(io::Error::other("snapshot nesting limit"));
        }
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::other("non-Unicode file name"))?;
            if name.ends_with([' ', '.']) || name.contains([':', '\\']) {
                return Err(io::Error::other("ambiguous file name"));
            }
            let src = entry.path();
            if excluded(name)
                || (depth == 0 && name.eq_ignore_ascii_case("run.lock"))
                || self.hidden.contains(&folded(&src)?)
            {
                continue;
            }
            let meta = fs::symlink_metadata(&src)?;
            if link(&meta) {
                continue;
            }
            let dst = to.join(name);
            if meta.is_dir() {
                #[cfg(windows)]
                let _pin = crate::sys_windows::pin_dir(&src)?;
                policy.directory(&dst)?;
                self.walk(&src, &dst, policy, depth + 1)?;
            } else if meta.is_file() {
                #[cfg(windows)]
                let file = crate::sys_windows::open_file(&src)?;
                #[cfg(not(windows))]
                let file = File::open(&src)?;
                let len = file.metadata()?.len();
                self.files = self
                    .files
                    .checked_sub(1)
                    .ok_or_else(|| io::Error::other("snapshot file limit"))?;
                self.bytes = self
                    .bytes
                    .checked_sub(len)
                    .ok_or_else(|| io::Error::other("snapshot byte limit"))?;
                // Copy bytes only. Never propagate host attributes, ACLs or alternate streams.
                let mut out = policy.file(&dst)?;
                if io::copy(&mut file.take(len + 1), &mut out)? != len {
                    return Err(io::Error::other("workspace file changed during snapshot"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slots::Maintenance;

    struct Plain;
    impl Destination for Plain {
        fn directory(&self, p: &Path) -> io::Result<()> {
            fs::create_dir(p)
        }
        fn file(&self, p: &Path) -> io::Result<File> {
            File::create_new(p)
        }
    }

    #[test]
    fn case_insensitive_exclusions_and_links() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir(&src)?;
        fs::create_dir(&dst)?;
        for name in [
            ".ENV",
            ".env.PROD",
            "AUTH.JSON",
            "MySecret.txt",
            "key.PEM",
            "ID_ED25519.pub",
            "xTokenX",
            "CREDENTIALS.JSON",
            "Hidden",
        ] {
            fs::write(src.join(name), b"fixture")?;
        }
        for name in [".Git", "TaRgEt", "Private"] {
            fs::create_dir(src.join(name))?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path(), src.join("link"))?;
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let status = std::process::Command::new("cmd.exe")
                .creation_flags(0x08000000)
                .args(["/d", "/c", "mklink", "/J"])
                .arg(src.join("junction"))
                .arg(tmp.path())
                .output()?
                .status;
            assert!(status.success());
        }
        fs::write(src.join("ok"), b"visible")?;
        Snapshot::new(&src, &["hIDDEN".into(), src.join("PRIVATE")])?.copy(&dst, &Plain)?;
        assert_eq!(fs::read_dir(&dst)?.count(), 1);
        assert_eq!(fs::read(dst.join("ok"))?, b"visible");
        Ok(())
    }

    #[test]
    fn exceeded_limits_discard_partial_work() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let src = tmp.path().join("src");
        fs::create_dir(&src)?;
        for name in ["one", "two"] {
            fs::write(src.join(name), b"x")?;
        }
        let guard = Maintenance::acquire(tmp.path())?;
        for (files, bytes) in [(1, MAX_BYTES), (MAX_FILES, 1)] {
            let run = guard.start(tmp.path(), |p| fs::create_dir(p))?;
            let path = run.path.clone();
            let snap = Snapshot {
                files,
                bytes,
                ..Snapshot::new(&src, &[])?
            };
            assert!(snap.copy(&path, &Plain).is_err());
            drop(run);
            assert!(!path.exists());
        }
        Ok(())
    }
}
