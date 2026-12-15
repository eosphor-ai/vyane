//! Process-local pinning for a mutating execution workdir.
//!
//! A canonical path is useful audit evidence, but it is not an execution
//! capability: another process can rename or replace that path after
//! admission.  [`PinnedWorkdir`] keeps the admitted directory itself open so
//! Unix harnesses can inherit the stable object rather than reopening the
//! path.  The handle is intentionally not serializable; [`WorkdirIdentity`]
//! is the separate, serializable evidence used for drift checks.

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

#[cfg(any(windows, test))]
use crate::securefile::{SecureFileError, WindowsFileId};
use crate::{ErrorKind, Result, VyaneError};

/// Workspace directory names whose contents a host tool executes or trusts
/// outside any sandbox: git hooks and `core.fsmonitor` / `core.hooksPath` in
/// `.git`, and harness settings and hooks in `.vyane`, `.codex` and
/// `.claude`.
///
/// Sandboxed execution (native file tools and command writable roots) must
/// never write beneath a path that has any component equal to one of these
/// names or to one of [`HOST_CONTROL_FILE_NAMES`], compared ASCII
/// case-insensitively. This is a hard floor that no policy exclusion list can
/// relax.
pub const HOST_CONTROL_COMPONENTS: [&str; 4] = [".git", ".vyane", ".codex", ".claude"];

/// Workspace file names that a supported harness reads at startup and acts on
/// outside any sandbox: `.mcp.json` is Claude Code's project MCP server
/// configuration, and Claude Code launches an approved server's `command` on
/// the host when it next starts in that workdir. Its permission flags
/// (`--permission-mode`, `--disallowedTools`) do not govern MCP server
/// startup.
///
/// These fall under the same floor as [`HOST_CONTROL_COMPONENTS`] and are
/// matched as whole components at any depth, so a directory with one of these
/// names is refused too.
pub const HOST_CONTROL_FILE_NAMES: [&str; 1] = [".mcp.json"];

/// Whether `component` names a host control directory or file (see
/// [`HOST_CONTROL_COMPONENTS`] and [`HOST_CONTROL_FILE_NAMES`]), ignoring
/// ASCII case, Windows trailing dots/spaces, and NTFS alternate data stream
/// (`:stream`) suffixes.
#[must_use]
pub fn is_host_control_component(component: &OsStr) -> bool {
    let bytes = component.as_encoded_bytes();
    // Strip any NTFS alternate data stream suffix (`base:stream[:type]`).
    let base = match bytes.iter().position(|&b| b == b':') {
        Some(colon) => &bytes[..colon],
        None => bytes,
    };
    // Strip trailing ASCII dots and spaces, which Win32 path normalization
    // drops when resolving file and directory names.
    let trimmed = trim_trailing_dots_and_spaces(base);
    HOST_CONTROL_COMPONENTS
        .iter()
        .chain(HOST_CONTROL_FILE_NAMES.iter())
        .any(|control| trimmed.eq_ignore_ascii_case(control.as_bytes()))
}

fn trim_trailing_dots_and_spaces(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if matches!(last, b'.' | b' ') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Serializable identity of an opened execution directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkdirIdentity {
    /// Filesystem device number on Unix, or volume serial number on Windows.
    pub device: u64,
    /// Inode number on Unix, or a losslessly representable Windows file ID.
    pub inode: u64,
}

#[cfg(any(windows, test))]
impl WorkdirIdentity {
    fn from_windows_file_id(id: WindowsFileId) -> std::result::Result<Self, SecureFileError> {
        let (device, inode) = id.identity_pair()?;
        Ok(Self { device, inode })
    }
}

/// Record evidence from a live Windows workspace, not a path or a grant.
/// Recheck the complete chain before converting the frozen file ID. An ID
/// wider than the ledger can represent is refused rather than truncated.
/// Keep the workspace alive independently: this identity holds no handles
/// and cannot be used as a [`PinnedWorkdir`].
#[cfg(windows)]
impl TryFrom<&crate::securefile::PinnedWorkspace> for WorkdirIdentity {
    type Error = SecureFileError;

    fn try_from(
        pin: &crate::securefile::PinnedWorkspace,
    ) -> std::result::Result<Self, Self::Error> {
        pin.verify()?;
        Self::from_windows_file_id(pin.file_id())
    }
}

/// An opened, stable execution directory.
///
/// Clones share the same open file description.  No serialization
/// implementation is provided, so an audit snapshot cannot turn back into an
/// executable directory handle after a process boundary.
#[derive(Clone)]
pub struct PinnedWorkdir {
    canonical_path: PathBuf,
    identity: WorkdirIdentity,
    handle: Arc<File>,
}

impl PinnedWorkdir {
    /// Open and identify an existing directory for mutating execution.
    ///
    /// Linux is the currently supported enforcement platform.  Other
    /// platforms fail closed instead of degrading to a path-only check.
    #[cfg(target_os = "linux")]
    pub fn open(requested_path: impl AsRef<Path>) -> Result<Self> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;

        let requested_path = requested_path.as_ref();
        // The open is the linearization point: first acquire the directory
        // object, then derive its audit path through that handle. Never resolve
        // a pathname and subsequently reopen the resolved string.
        for _ in 0..3 {
            let handle = File::open(requested_path).map_err(|source| {
                VyaneError::with_source(ErrorKind::Io, "failed to pin execution workdir", source)
            })?;
            let handle_metadata = handle.metadata().map_err(|source| {
                VyaneError::with_source(
                    ErrorKind::Io,
                    "failed to inspect pinned execution workdir",
                    source,
                )
            })?;
            if !handle_metadata.is_dir() {
                return Err(VyaneError::new(
                    ErrorKind::Unsupported,
                    "mutating execution workdir is not a directory",
                ));
            }

            let fd_path = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
            let canonical_path = match std::fs::canonicalize(&fd_path) {
                Ok(path) => path,
                Err(_) => continue,
            };
            let audit_metadata = match std::fs::metadata(&canonical_path) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            let requested_metadata = match std::fs::metadata(requested_path) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            if handle_metadata.dev() != audit_metadata.dev()
                || handle_metadata.ino() != audit_metadata.ino()
                || handle_metadata.dev() != requested_metadata.dev()
                || handle_metadata.ino() != requested_metadata.ino()
            {
                continue;
            }
            return Ok(Self {
                canonical_path,
                identity: WorkdirIdentity {
                    device: handle_metadata.dev(),
                    inode: handle_metadata.ino(),
                },
                handle: Arc::new(handle),
            });
        }
        Err(VyaneError::new(
            ErrorKind::Io,
            "execution workdir changed repeatedly during admission",
        ))
    }

    /// Rebuild a pin from an already inherited directory descriptor.
    ///
    /// The caller transfers ownership of `handle` and supplies the frozen
    /// parent-side audit identity. The current pathname is deliberately not
    /// reopened: it may have been renamed or replaced after submission.
    #[cfg(target_os = "linux")]
    pub fn from_open_file(
        canonical_path: impl Into<PathBuf>,
        handle: File,
        expected_identity: &WorkdirIdentity,
    ) -> Result<Self> {
        use std::os::unix::fs::MetadataExt as _;

        let canonical_path = canonical_path.into();
        if !canonical_path.is_absolute() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "inherited pinned workdir audit path is not absolute",
            ));
        }
        let metadata = handle.metadata().map_err(|source| {
            VyaneError::with_source(
                ErrorKind::Io,
                "failed to inspect inherited pinned workdir",
                source,
            )
        })?;
        if !metadata.is_dir() {
            return Err(VyaneError::new(
                ErrorKind::Unsupported,
                "inherited mutating workdir handle is not a directory",
            ));
        }
        let observed = WorkdirIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        if &observed != expected_identity {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "inherited pinned workdir identity does not match frozen admission",
            ));
        }
        Ok(Self {
            canonical_path,
            identity: observed,
            handle: Arc::new(handle),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn from_open_file(
        _canonical_path: impl Into<PathBuf>,
        _handle: File,
        _expected_identity: &WorkdirIdentity,
    ) -> Result<Self> {
        Err(VyaneError::new(
            ErrorKind::Unsupported,
            "inherited pinned workdirs are currently supported only on Linux",
        ))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn open(_canonical_path: impl AsRef<Path>) -> Result<Self> {
        Err(VyaneError::new(
            ErrorKind::Unsupported,
            "pinned mutating workdirs are currently supported only on Linux",
        ))
    }

    pub fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }

    pub fn identity(&self) -> &WorkdirIdentity {
        &self.identity
    }

    /// Borrow the process-local directory handle.
    ///
    /// Harness spawn code duplicates this handle before `fork`; callers must
    /// never persist its numeric descriptor.
    pub fn handle(&self) -> &File {
        &self.handle
    }
}

impl fmt::Debug for PinnedWorkdir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedWorkdir")
            .field("canonical_path", &self.canonical_path)
            .field("identity", &self.identity)
            .field("handle", &"<process-local>")
            .finish()
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    #[test]
    fn open_linearizes_on_handle_and_derives_canonical_symlink_target() {
        let root = tempfile::tempdir().unwrap();
        let actual = root.path().join("actual");
        let requested = root.path().join("requested-link");
        std::fs::create_dir(&actual).unwrap();
        std::os::unix::fs::symlink(&actual, &requested).unwrap();

        let pinned = PinnedWorkdir::open(&requested).unwrap();
        let metadata = pinned.handle().metadata().unwrap();
        assert_eq!(pinned.canonical_path(), actual.as_path());
        assert_eq!(pinned.identity().device, metadata.dev());
        assert_eq!(pinned.identity().inode, metadata.ino());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod windows_identity_tests {
    use super::WorkdirIdentity;
    use crate::securefile::WindowsFileId;

    #[test]
    fn windows_identity_maps_both_fields_without_truncation() {
        let mut id = WindowsFileId {
            volume_serial: 0xfedc_ba98_7654_3210,
            file_id: [0; 16],
        };
        let inode = 0x0123_4567_89ab_cdef_u64;
        id.file_id[..8].copy_from_slice(&inode.to_le_bytes());
        let identity = WorkdirIdentity::from_windows_file_id(id).unwrap();
        assert_eq!(identity.device, id.volume_serial);
        assert_eq!(identity.inode, inode);

        id.file_id[15] = 1;
        let err = WorkdirIdentity::from_windows_file_id(id).unwrap_err();
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::Unsupported));
    }

    #[cfg(windows)]
    #[test]
    fn workspace_clone_keeps_the_chain_pinned_until_the_last_drop() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        let leaf = parent.join("workspace");
        fs::create_dir_all(&leaf).unwrap();
        let pin = crate::pin_workspace_directory(&leaf).unwrap();
        let clone = pin.clone();
        let identity = pin.file_id();
        assert!(std::ptr::eq(pin.pinned(), clone.pinned()));
        drop(pin);

        clone.verify().unwrap();
        assert_eq!(clone.file_id(), identity);
        let moved = parent.join("moved");
        let renamed_parent = root.path().join("renamed");
        assert!(fs::rename(&leaf, &moved).is_err());
        assert!(fs::rename(&parent, &renamed_parent).is_err());
        drop(clone);
        fs::rename(&leaf, &moved).unwrap();
        fs::rename(&parent, &renamed_parent).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_identity_is_not_a_mutating_execution_capability() {
        use super::PinnedWorkdir;
        use crate::ErrorKind;

        let root = tempfile::tempdir().unwrap();
        let pin = crate::pin_workspace_directory(root.path()).unwrap();
        let path = pin.ordinary_path();
        assert_eq!(
            PinnedWorkdir::open(path).unwrap_err().kind,
            ErrorKind::Unsupported
        );

        let handle = pin.pinned().fd().unwrap().try_clone().unwrap();
        let live = crate::securefile::file_id_info(&handle).unwrap();
        let evidence = WorkdirIdentity::try_from(&pin);
        let Ok(inode) = u64::try_from(u128::from_le_bytes(live.file_id)) else {
            assert_eq!(
                evidence.unwrap_err().io_kind(),
                Some(std::io::ErrorKind::Unsupported)
            );
            return;
        };
        let identity = evidence.unwrap();
        assert_eq!(identity.device, live.volume_serial);
        assert_eq!(identity.inode, inode);
        let err = PinnedWorkdir::from_open_file(path, handle, &identity).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
    }
}

#[cfg(test)]
mod control_component_tests {
    use std::ffi::OsStr;

    use proptest::prelude::*;

    use super::{HOST_CONTROL_COMPONENTS, HOST_CONTROL_FILE_NAMES, is_host_control_component};

    #[test]
    fn host_control_components_match_whole_names_ignoring_ascii_case() {
        for name in [".git", ".GIT", ".Git", ".vyane", ".CODEX", ".Claude"] {
            assert!(is_host_control_component(OsStr::new(name)), "{name}");
        }
        for name in ["git", ".github", ".gitignore", "x.git", ".claude2", "", "."] {
            assert!(!is_host_control_component(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn host_control_file_names_match_whole_names_ignoring_ascii_case() {
        for name in [".mcp.json", ".MCP.json", ".Mcp.Json"] {
            assert!(is_host_control_component(OsStr::new(name)), "{name}");
        }
        for name in [
            "mcp.json",
            ".mcp.json.bak",
            "x.mcp.json",
            ".mcp",
            ".mcp.jsonc",
        ] {
            assert!(!is_host_control_component(OsStr::new(name)), "{name}");
        }
    }

    #[test]
    fn host_control_components_reject_windows_trailing_dots_spaces_and_ntfs_ads() {
        for name in [
            ".git.",
            ".git ",
            ".git. . ",
            ".GIT...",
            ".vyane.",
            ".codex ",
            ".claude. ",
            ".mcp.json ",
            ".mcp.json.",
            ".MCP.JSON . .",
            ".git::$INDEX_ALLOCATION",
            ".GIT::$INDEX_ALLOCATION",
            ".git:$DATA",
            ".git. ::$INDEX_ALLOCATION",
            ".vyane:stream",
            ".codex.:$DATA",
            ".claude :alt:$DATA",
            ".mcp.json:$DATA",
            ".mcp.json :stream:$DATA",
            ".mcp.json.::$DATA",
        ] {
            assert!(
                is_host_control_component(OsStr::new(name)),
                "expected host control component to be rejected: {name:?}"
            );
        }

        for benign in [
            "..",
            "...",
            "   ",
            ":$DATA",
            ". :$DATA",
            ".gitignore.",
            ".gitignore ",
            ".gitignore:$DATA",
            ".mcp.json.bak.",
            ".mcp.json.bak ",
            ".mcp.json.bak:$DATA",
            " .git",
            "prefix.git.",
            "prefix.git::$INDEX_ALLOCATION",
        ] {
            assert!(
                !is_host_control_component(OsStr::new(benign)),
                "expected benign component not to match: {benign:?}"
            );
        }
    }

    fn all_control_names() -> Vec<&'static str> {
        HOST_CONTROL_COMPONENTS
            .iter()
            .chain(HOST_CONTROL_FILE_NAMES.iter())
            .copied()
            .collect()
    }

    fn randomize_ascii_case(input: &str, mask: u64) -> String {
        input
            .chars()
            .enumerate()
            .map(|(idx, ch)| {
                if ch.is_ascii_alphabetic() && ((mask >> (idx % 64)) & 1 == 1) {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                }
            })
            .collect()
    }

    proptest! {
        #[test]
        fn prop_control_names_with_case_trailing_dots_spaces_and_ads_are_always_blocked(
            name_idx in 0usize..5,
            case_mask in any::<u64>(),
            trailing in "[. ]{0,8}",
            ads in proptest::option::of(":[A-Za-z0-9_$. :]{0,24}"),
        ) {
            let names = all_control_names();
            let base = randomize_ascii_case(names[name_idx % names.len()], case_mask);
            let mut candidate = format!("{base}{trailing}");
            if let Some(stream) = ads {
                candidate.push_str(&stream);
            }
            prop_assert!(
                is_host_control_component(OsStr::new(&candidate)),
                "variant was not blocked: {:?}",
                candidate
            );
        }

        #[test]
        fn prop_non_control_components_with_distinct_base_stay_allowed(
            base in "[A-Za-z0-9_-]{1,12}",
            trailing in "[. ]{0,6}",
            ads in proptest::option::of(":[A-Za-z0-9_$.]{0,16}"),
        ) {
            // None of the generated bases begin with '.', so none can equal a control name.
            let mut candidate = format!("{base}{trailing}");
            if let Some(stream) = ads {
                candidate.push_str(&stream);
            }
            prop_assert!(
                !is_host_control_component(OsStr::new(&candidate)),
                "benign component was falsely blocked: {:?}",
                candidate
            );
        }
    }
}
