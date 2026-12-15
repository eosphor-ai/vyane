//! Private-file and no-follow primitives for POSIX and Windows.
//!
//! On POSIX each function is a straight passthrough of the original call. On
//! Windows each function either provides an equivalent guarantee or fails loudly.
//!
//! POSIX passthroughs are `open` with `O_NOFOLLOW` (and the non-inheritable
//! flag `os.open` sets), `chmod` / `fchmod`, `open(O_DIRECTORY)` plus `fsync`,
//! `rename`, and `getuid` / `geteuid`. A path check uses `stat`, which follows
//! a symlink. `pin_directory` fails on POSIX: callers keep using a directory
//! file descriptor there.
//!
//! Windows equivalents:
//!
//! * `open_nofollow` opens the leaf with `FILE_FLAG_OPEN_REPARSE_POINT` and
//!   rejects it when the handle's reparse tag is `IO_REPARSE_TAG_SYMLINK` or
//!   `IO_REPARSE_TAG_MOUNT_POINT`. Other reparse points (OneDrive, dedup, WSL,
//!   and the rest) stay ordinary files, matching POSIX `O_NOFOLLOW`.
//! * `private_problem` / `owned_by_current_user` read the security descriptor.
//!   The owner must be the current user or the token's default owner. Every
//!   allow ACE that applies must be the current user, `SYSTEM`,
//!   `Administrators`, or `OWNER RIGHTS`. A NULL DACL, an Everyone or Users
//!   allow, or an allow ACE this module does not parse is not private. `st`
//!   and `effective` are ignored: the live descriptor is the answer. A symlink
//!   or junction is not owned and not private.
//! * `make_private` / `make_private_fd` install a protected DACL for the
//!   current user (inheritable on a directory). An owner that is neither the
//!   current user nor the token's default owner is refused, even if
//!   `WRITE_DAC` would allow the write. A mode with group or other bits is not
//!   a privacy request on Windows; it only toggles the read-only attribute.
//! * `fsync_directory` opens the directory for write and calls
//!   `FlushFileBuffers`.
//! * `replace` is `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`. A read-only target
//!   has that attribute cleared for the rename and restored if the rename
//!   still fails. Access-denied and sharing-violation errors are retried for
//!   about one second.
//! * `pin_directory` holds every component from the volume root open without
//!   `FILE_SHARE_DELETE` and rejects a symlink or junction component. The
//!   absolute path is the path those handles name. On a `\\?\` path, `.` and
//!   `..` are literal directory names, so they are opened as themselves.
//!   `GetFullPathNameW` has already removed them from an ordinary path.
//!
//! Crate-internal Windows primitives for pinning a working directory:
//! `file_id_info` (`FileIdInfo`), `final_path_by_handle`
//! (`GetFinalPathNameByHandleW`), `volume_fs_name`
//! (`GetVolumeInformationByHandleW`), `is_remote` (`FileRemoteProtocolInfo`),
//! `ordinary_path_from_verbatim`, and [`PinnedDirectory`]'s `verify_leaf`
//! recheck. The name-surrogate, UNC, file-system, and DOS-device decisions
//! they use are pure functions and run on every platform's tests.
//!
//! `O_APPEND` without `O_TRUNC` uses `FILE_APPEND_DATA` and not
//! `FILE_WRITE_DATA`, so writes land at end of file. `O_APPEND` together with
//! `O_TRUNC` truncates and then leaves a writable handle: a Rust [`File`] has
//! no CRT `O_APPEND` bit. POSIX passes both flags through to `open`.
//!
//! # What CI runs
//!
//! Linux and macOS CI execute the POSIX passthrough, including symlink
//! rejection, `chmod` / `fchmod`, directory `fsync`, and `rename`. They also
//! execute the pure decision tables below (which reparse tags count as links,
//! and which DACL entries count as private). They do not open a Windows
//! handle, read a security descriptor, or pin a directory.
//!
//! The Win32 calls are `cfg(windows)`. Windows CI is what compiles and runs
//! them. A green Linux run does not certify a live ACL. Constants used by the
//! decision tables are checked against `windows-sys` when that target is
//! built, so a drifted tag or ACE number fails that build instead of being
//! reinterpreted here.

use std::fmt;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// `true` when this build's private-file primitives use the Windows guarantees.
pub const IS_WINDOWS: bool = cfg!(windows);

/// `0o600`, the private file mode.
///
/// ```
/// assert_eq!(vyane_core::PRIVATE_FILE_MODE, 0o600);
/// ```
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// `0o700`, the private directory mode.
///
/// ```
/// assert_eq!(vyane_core::PRIVATE_DIR_MODE, 0o700);
/// ```
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Why a file or directory is not private.
///
/// The text is `"owner"` or `"mode"`, the same two results the checks report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateProblem {
    /// The owner is not the current user (and, on Windows, not the token's
    /// default owner). A symlink or junction on Windows is reported here.
    Owner,
    /// Group/other permission bits are set, or the Windows DACL is not private.
    Mode,
}

impl PrivateProblem {
    /// `"owner"` or `"mode"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Mode => "mode",
        }
    }
}

impl fmt::Display for PrivateProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Open flags for [`open_nofollow`].
///
/// On POSIX the bits are the platform `O_*` values and are passed through to
/// `open` with `O_NOFOLLOW` and `O_CLOEXEC` added. On Windows the named flags
/// are the MSVC CRT values CPython exposes as `os.O_*`; only `RDONLY`,
/// `WRONLY`, `RDWR`, `CREAT`, `EXCL`, `TRUNC`, and `APPEND` change the open.
///
/// `RDONLY` is zero on both platforms. It is the access mode when neither
/// `WRONLY` nor `RDWR` is set. [`OpenFlags::contains`] is true for `RDONLY`
/// on every value, because masking with zero never removes a bit.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenFlags(u32);

impl OpenFlags {
    /// `O_RDONLY` (`0`).
    pub const RDONLY: Self = Self(0);

    /// `O_WRONLY`.
    #[cfg(unix)]
    pub const WRONLY: Self = Self(rustix::fs::OFlags::WRONLY.bits());
    /// `O_WRONLY` (`1` on Windows).
    #[cfg(windows)]
    pub const WRONLY: Self = Self(1);

    /// `O_RDWR`.
    #[cfg(unix)]
    pub const RDWR: Self = Self(rustix::fs::OFlags::RDWR.bits());
    /// `O_RDWR` (`2` on Windows).
    #[cfg(windows)]
    pub const RDWR: Self = Self(2);

    /// `O_CREAT`.
    #[cfg(unix)]
    pub const CREAT: Self = Self(rustix::fs::OFlags::CREATE.bits());
    /// `O_CREAT` (`0x100` on Windows).
    #[cfg(windows)]
    pub const CREAT: Self = Self(0x0100);

    /// `O_EXCL`.
    #[cfg(unix)]
    pub const EXCL: Self = Self(rustix::fs::OFlags::EXCL.bits());
    /// `O_EXCL` (`0x400` on Windows).
    #[cfg(windows)]
    pub const EXCL: Self = Self(0x0400);

    /// `O_TRUNC`.
    #[cfg(unix)]
    pub const TRUNC: Self = Self(rustix::fs::OFlags::TRUNC.bits());
    /// `O_TRUNC` (`0x200` on Windows).
    #[cfg(windows)]
    pub const TRUNC: Self = Self(0x0200);

    /// `O_APPEND`.
    #[cfg(unix)]
    pub const APPEND: Self = Self(rustix::fs::OFlags::APPEND.bits());
    /// `O_APPEND` (`8` on Windows).
    #[cfg(windows)]
    pub const APPEND: Self = Self(8);

    /// Bits exactly as stored.
    #[must_use]
    pub const fn from_raw(bits: u32) -> Self {
        Self(bits)
    }

    /// Stored bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Every bit of `other` is set. A zero `other` ([`Self::RDONLY`]) matches
    /// every value.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl fmt::Debug for OpenFlags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "OpenFlags({:#x})", self.0)
    }
}

impl std::ops::BitOr for OpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for OpenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[cfg(unix)]
const _: () = {
    assert!(OpenFlags::RDONLY.bits() == rustix::fs::OFlags::RDONLY.bits());
    assert!(OpenFlags::WRONLY.bits() == rustix::fs::OFlags::WRONLY.bits());
    assert!(OpenFlags::RDWR.bits() == rustix::fs::OFlags::RDWR.bits());
    assert!(OpenFlags::CREAT.bits() == rustix::fs::OFlags::CREATE.bits());
    assert!(OpenFlags::EXCL.bits() == rustix::fs::OFlags::EXCL.bits());
    assert!(OpenFlags::TRUNC.bits() == rustix::fs::OFlags::TRUNC.bits());
    assert!(OpenFlags::APPEND.bits() == rustix::fs::OFlags::APPEND.bits());
};

/// `lstat` fields [`is_link_stat`] reads.
///
/// On POSIX only [`Self::mode`] (`st_mode`) is consulted. On Windows,
/// [`Self::file_attributes`] is `st_file_attributes` and [`Self::reparse_tag`]
/// is `st_reparse_tag` (zero when the reparse-point attribute is clear).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStat {
    /// `st_mode`.
    pub mode: u32,
    /// Windows `st_file_attributes`. Ignored on POSIX.
    pub file_attributes: u32,
    /// Windows `st_reparse_tag`. Ignored on POSIX.
    pub reparse_tag: u32,
}

/// POSIX owner and mode, for the optional `st` argument.
///
/// On POSIX a provided snapshot is used instead of calling `stat` / `fstat`.
/// On Windows the snapshot is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatSnapshot {
    /// `st_uid`. Compared with [`current_user_id`] on POSIX.
    pub uid: u32,
    /// `st_mode`. Group and other bits are `mode & 0o077`.
    pub mode: u32,
}

/// A path or an already open file.
///
/// A path is `stat` on POSIX (the call follows a symlink) and a no-follow open
/// on Windows. A file is `fstat` on POSIX and the handle's descriptor on Windows.
#[derive(Clone, Copy)]
pub enum SecureTarget<'a> {
    /// Look up this path.
    Path(&'a Path),
    /// Use this open file. The caller keeps ownership.
    File(&'a File),
}

/// Failure from a private-file primitive.
#[derive(Debug, thiserror::Error)]
pub enum SecureFileError {
    /// An operating-system error. [`Self::raw_os_error`] is the errno on POSIX
    /// and the Win32 code on Windows, when the source carries one. A Windows
    /// `ELOOP`, `EISDIR`, `ENOTDIR`, or owner `EPERM` uses the matching
    /// [`io::ErrorKind`] and does not invent a Win32 code: those values are
    /// CRT errnos, and a raw code here is a Win32 error.
    #[error("{message}")]
    Io {
        /// Path and operation, when this module has them.
        message: String,
        /// The underlying error. Its kind and raw code are unchanged.
        #[source]
        source: io::Error,
    },
    /// Windows `make_private_fd` was asked for a mode with group or other bits.
    #[error("make_private_fd only narrows access; mode {mode:#o} is not private")]
    ModeNotPrivate {
        /// The rejected mode.
        mode: u32,
    },
    /// [`PinnedDirectory::child`] was given something other than one component.
    #[error("not a single path component: {name:?}")]
    NotASingleComponent {
        /// The rejected component.
        name: String,
    },
    /// `pin_directory` was called on POSIX.
    #[error(
        "pin_directory is the Windows stand-in for O_DIRECTORY/dir_fd walks; POSIX callers use dir_fd directly"
    )]
    PinDirectoryUnsupported,
    /// [`PinnedDirectory::fd`] was used after [`PinnedDirectory::close`].
    #[error("pinned directory is closed")]
    PinnedDirectoryClosed,
}

impl SecureFileError {
    /// [`io::ErrorKind`] when this is an operating-system error.
    #[must_use]
    pub fn io_kind(&self) -> Option<io::ErrorKind> {
        match self {
            Self::Io { source, .. } => Some(source.kind()),
            _ => None,
        }
    }

    /// errno on POSIX, Win32 code on Windows, when the source has one.
    #[must_use]
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io { source, .. } => source.raw_os_error(),
            _ => None,
        }
    }
}

impl From<io::Error> for SecureFileError {
    fn from(source: io::Error) -> Self {
        let message = source.to_string();
        Self::Io { message, source }
    }
}

/// A directory chain held open so no component can be swapped.
///
/// On Windows every component from the volume root through `path` is open
/// without `FILE_SHARE_DELETE`, and none of them is a symlink or junction.
/// `path`, [`Self::child`], and [`Self::open`] use that same absolute path.
/// On a `\\?\` path, `.` and `..` are literal components of it.
/// Dropping the value closes those handles. On POSIX the value cannot be
/// constructed: [`pin_directory`] returns [`SecureFileError::PinDirectoryUnsupported`].
#[must_use = "the directory stays pinned only while this value is held"]
pub struct PinnedDirectory {
    #[cfg(windows)]
    path: PathBuf,
    #[cfg(windows)]
    files: Vec<File>,
    #[cfg(unix)]
    _never: std::convert::Infallible,
}

impl fmt::Debug for PinnedDirectory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(windows)]
        {
            formatter
                .debug_struct("PinnedDirectory")
                .field("path", &self.path)
                .field("open_directories", &self.files.len())
                .finish()
        }
        #[cfg(unix)]
        {
            let _ = self;
            formatter.write_str("PinnedDirectory")
        }
    }
}

#[cfg(unix)]
impl PinnedDirectory {
    fn dead(&self) -> ! {
        match self._never {}
    }

    /// Absolute path that was pinned.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dead()
    }

    /// Open file for the pinned leaf directory.
    pub fn fd(&self) -> Result<&File, SecureFileError> {
        self.dead()
    }

    /// `fstat` of the pinned leaf.
    pub fn stat(&self) -> Result<std::fs::Metadata, SecureFileError> {
        self.dead()
    }

    /// Path of one direct child. `name` must be a single component.
    pub fn child(&self, name: &str) -> Result<PathBuf, SecureFileError> {
        let _ = name;
        self.dead()
    }

    /// `open_nofollow` of one direct child.
    pub fn open(&self, name: &str, flags: OpenFlags, mode: u32) -> Result<File, SecureFileError> {
        let _ = (name, flags, mode);
        self.dead()
    }

    /// Close the pinned handles. Later [`Self::fd`] fails.
    pub fn close(&mut self) {
        self.dead()
    }
}

#[cfg(windows)]
impl PinnedDirectory {
    /// Absolute path that was pinned.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Open file for the pinned leaf directory.
    pub fn fd(&self) -> Result<&File, SecureFileError> {
        self.files
            .last()
            .ok_or(SecureFileError::PinnedDirectoryClosed)
    }

    /// Metadata of the pinned leaf (`fstat`).
    pub fn stat(&self) -> Result<std::fs::Metadata, SecureFileError> {
        self.fd()?.metadata().map_err(SecureFileError::from)
    }

    /// Path of one direct child. `name` must be a single component: not empty,
    /// not `.` or `..`, and not containing `/`, `\`, or `:`.
    pub fn child(&self, name: &str) -> Result<PathBuf, SecureFileError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains(':')
        {
            return Err(SecureFileError::NotASingleComponent {
                name: name.to_owned(),
            });
        }
        Ok(self.path.join(name))
    }

    /// [`open_nofollow`] on one direct child.
    pub fn open(&self, name: &str, flags: OpenFlags, mode: u32) -> Result<File, SecureFileError> {
        let path = self.child(name)?;
        open_nofollow(&path, flags, mode)
    }

    /// Close the pinned handles. Later [`Self::fd`] fails.
    pub fn close(&mut self) {
        while self.files.pop().is_some() {}
    }
}

#[cfg(windows)]
impl Drop for PinnedDirectory {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(not(any(unix, windows)))]
compile_error!("securefile supports unix and windows");

/// Real user id, or the effective id when `effective` is true.
///
/// POSIX returns `getuid` / `geteuid`. Windows returns the process token's
/// user SID; `effective` does not change it, and reading the token can fail.
#[cfg(unix)]
#[must_use]
pub fn current_user_id(effective: bool) -> u32 {
    posix::current_user_id(effective)
}

/// Process token user SID. `effective` is ignored; reading the token can fail.
#[cfg(windows)]
pub fn current_user_id(effective: bool) -> Result<String, SecureFileError> {
    win::current_user_id(effective)
}

/// Whether `st` is a symlink or, on Windows, a junction.
///
/// POSIX is `S_ISLNK` and ignores the Windows fields. Windows also returns
/// true when the reparse-point attribute is set and the tag is
/// `IO_REPARSE_TAG_SYMLINK` (`0xA000000C`) or `IO_REPARSE_TAG_MOUNT_POINT`
/// (`0xA0000003`). Any other tag is an ordinary file or directory.
#[must_use]
pub fn is_link_stat(st: LinkStat) -> bool {
    #[cfg(unix)]
    {
        // `RawMode` is `u32` on Linux and `u16` on macOS.
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
        let raw = st.mode as rustix::fs::RawMode;
        if rustix::fs::FileType::from_raw_mode(raw) == rustix::fs::FileType::Symlink {
            return true;
        }
        let _ = (st.file_attributes, st.reparse_tag);
        false
    }
    #[cfg(windows)]
    {
        classify_windows_link(st.mode, st.file_attributes, st.reparse_tag)
    }
}

/// Open `path` without following a symlink at the leaf.
///
/// `mode` is used when `CREAT` creates the file. Pass `0o777` for the usual
/// open default; the process umask still applies on POSIX. The returned file
/// is binary and non-inheritable.
///
/// A symlink or junction at the leaf fails with the same [`io::ErrorKind`] as
/// `ELOOP`. On Windows a directory fails with [`io::ErrorKind::IsADirectory`]. POSIX
/// `open` of a real directory succeeds. `CREAT|EXCL` on an existing file fails
/// with [`io::ErrorKind::AlreadyExists`].
pub fn open_nofollow(
    path: impl AsRef<Path>,
    flags: OpenFlags,
    mode: u32,
) -> Result<File, SecureFileError> {
    #[cfg(unix)]
    {
        posix::open_nofollow(path.as_ref(), flags, mode)
    }
    #[cfg(windows)]
    {
        win::open_nofollow(path.as_ref(), flags, mode)
    }
}

/// `fsync` a directory so a rename in it is durable.
///
/// POSIX is `open(O_RDONLY|O_DIRECTORY)` plus `fsync`, and it follows a
/// symlink to a directory. Windows opens the directory for write and calls
/// `FlushFileBuffers`.
pub fn fsync_directory(path: impl AsRef<Path>) -> Result<(), SecureFileError> {
    #[cfg(unix)]
    {
        posix::fsync_directory(path.as_ref())
    }
    #[cfg(windows)]
    {
        win::fsync_directory(path.as_ref())
    }
}

/// `None` when `target` is private, otherwise `"owner"` or `"mode"`.
///
/// POSIX compares the owner with [`current_user_id`]`(effective)` and then
/// checks `mode & 0o077`. A provided `st` skips the `stat` / `fstat` call.
/// Windows reads the live security descriptor and ignores `st` and `effective`.
pub fn private_problem(
    target: SecureTarget<'_>,
    st: Option<StatSnapshot>,
    effective: bool,
) -> Result<Option<PrivateProblem>, SecureFileError> {
    #[cfg(unix)]
    {
        posix::private_problem(target, st, effective)
    }
    #[cfg(windows)]
    {
        let _ = (st, effective);
        win::private_problem(target)
    }
}

/// Whether `target` is owned by the current user.
///
/// POSIX compares `st_uid` with [`current_user_id`]`(effective)`. Windows
/// compares the owner SID with the current user and the token's default owner,
/// ignores `st` and `effective`, and reports a symlink or junction as not owned.
pub fn owned_by_current_user(
    target: SecureTarget<'_>,
    st: Option<StatSnapshot>,
    effective: bool,
) -> Result<bool, SecureFileError> {
    #[cfg(unix)]
    {
        posix::owned_by_current_user(target, st, effective)
    }
    #[cfg(windows)]
    {
        let _ = (st, effective);
        win::owned_by_current_user(target)
    }
}

/// Restrict `path` to the current user.
///
/// `None` uses [`PRIVATE_DIR_MODE`] for a directory and [`PRIVATE_FILE_MODE`]
/// for anything else (`isdir` / the directory attribute). POSIX `chmod`s that
/// mode and follows a symlink. Windows installs the protected DACL, refuses a
/// symlink or junction with the same [`io::ErrorKind`] as `ELOOP`, and refuses a
/// foreign owner with [`io::ErrorKind::PermissionDenied`]. A Windows mode whose
/// group or other bits are set only toggles the read-only attribute.
pub fn make_private(path: impl AsRef<Path>, mode: Option<u32>) -> Result<(), SecureFileError> {
    #[cfg(unix)]
    {
        posix::make_private(path.as_ref(), mode)
    }
    #[cfg(windows)]
    {
        win::make_private(path.as_ref(), mode)
    }
}

/// `fchmod(file, mode)` on POSIX.
///
/// Windows reopens the same file object (no path lookup) and installs a
/// non-inheritable owner DACL. A mode with group or other bits is
/// [`SecureFileError::ModeNotPrivate`] and the DACL is left unchanged.
/// [`PRIVATE_FILE_MODE`] is the mode callers pass when they want `0o600`.
pub fn make_private_fd(file: &File, mode: u32) -> Result<(), SecureFileError> {
    #[cfg(unix)]
    {
        posix::make_private_fd(file, mode)
    }
    #[cfg(windows)]
    {
        win::make_private_fd(file, mode)
    }
}

/// Rename `src` over `dst`.
///
/// POSIX is `rename`. Windows is `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`.
/// A read-only target has that attribute cleared for the rename and restored
/// if the rename still fails. `ERROR_ACCESS_DENIED` and `ERROR_SHARING_VIOLATION`
/// are retried for about one second when `src` still exists; every other error
/// is returned as-is.
pub fn replace(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> Result<(), SecureFileError> {
    #[cfg(unix)]
    {
        posix::replace(src.as_ref(), dst.as_ref())
    }
    #[cfg(windows)]
    {
        win::replace(src.as_ref(), dst.as_ref())
    }
}

/// Pin `path` on Windows. On POSIX this fails and does not open anything.
///
/// Windows opens each component of the absolute path without
/// `FILE_SHARE_DELETE`. On a `\\?\` path, `.` and `..` stay literal directory
/// names, so the handles are the objects [`PinnedDirectory::path`],
/// [`PinnedDirectory::child`], and [`PinnedDirectory::open`] use. An ordinary
/// path is normalized by `GetFullPathNameW` before that walk.
pub fn pin_directory(path: impl AsRef<Path>) -> Result<PinnedDirectory, SecureFileError> {
    #[cfg(unix)]
    {
        let _ = path;
        Err(SecureFileError::PinDirectoryUnsupported)
    }
    #[cfg(windows)]
    {
        win::pin_directory(path.as_ref())
    }
}

/// Windows handle metadata used to enforce file and workspace isolation
/// boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHandleBoundaryInfo {
    /// Win32 `dwFileAttributes` from the open handle.
    pub file_attributes: u32,
    /// Win32 `ReparseTag` (`0` when `FILE_ATTRIBUTE_REPARSE_POINT` is clear).
    pub reparse_tag: u32,
    /// Win32 `nNumberOfLinks` from `GetFileInformationByHandle`.
    pub number_of_links: u32,
}

/// Why a Windows file or directory handle fails boundary validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsBoundaryViolation {
    /// Multiple hard links (`nNumberOfLinks > 1`) alias the underlying object.
    HardLink { links: u32 },
    /// A reparse point (name surrogate on directories, or any reparse point on
    /// strict regular files) could redirect outside the isolated boundary.
    ReparsePoint { tag: u32 },
    /// Sensitive Windows attribute bits (`HIDDEN`, `SYSTEM`, or `DEVICE`) are
    /// set on the inspected handle.
    SensitiveAttributes { attributes: u32 },
}

/// A verified Windows workspace directory held pinned so no component from the
/// volume root to the leaf can be renamed, deleted, or swapped while a child
/// process starts. Clones share the entire chain of open handles; only the
/// last drop releases the pin.
///
/// Unlike [`PinnedDirectory`], construction enforces strict workspace boundary
/// checks on every component (wide name-surrogate reparse tag rejection,
/// `nNumberOfLinks <= 1`, sensitive attribute-bit checks, local non-UNC volume,
/// and verified ordinary path conversion from the handle's final path).
/// On POSIX the value cannot be constructed: [`pin_workspace_directory`]
/// returns [`SecureFileError::PinDirectoryUnsupported`].
#[derive(Clone)]
#[must_use = "the workspace stays pinned until the last copy is dropped"]
pub struct PinnedWorkspace {
    #[cfg(windows)]
    pinned: std::sync::Arc<PinnedDirectory>,
    #[cfg(windows)]
    ordinary_path: PathBuf,
    #[cfg(windows)]
    frozen_id: WindowsFileId,
    #[cfg(unix)]
    _never: std::convert::Infallible,
}

impl fmt::Debug for PinnedWorkspace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(windows)]
        {
            formatter
                .debug_struct("PinnedWorkspace")
                .field("ordinary_path", &self.ordinary_path)
                .field("open_directories", &self.pinned.files.len())
                .finish()
        }
        #[cfg(unix)]
        {
            let _ = self;
            formatter.write_str("PinnedWorkspace")
        }
    }
}

#[cfg(unix)]
impl PinnedWorkspace {
    fn dead(&self) -> ! {
        match self._never {}
    }

    /// Verified ordinary path of the pinned workspace directory.
    #[must_use]
    pub fn ordinary_path(&self) -> &Path {
        self.dead()
    }

    /// Borrow the underlying pinned directory chain.
    #[must_use]
    pub fn pinned(&self) -> &PinnedDirectory {
        self.dead()
    }

    /// Re-verify every level of the pinned workspace against its frozen
    /// identity and strict boundary rules.
    pub fn verify(&self) -> Result<(), SecureFileError> {
        self.dead()
    }
}

#[cfg(windows)]
impl PinnedWorkspace {
    /// Verified ordinary path (`C:\...`) derived from the pinned handle.
    #[must_use]
    pub fn ordinary_path(&self) -> &Path {
        &self.ordinary_path
    }

    /// Borrow the underlying pinned directory chain.
    #[must_use]
    pub fn pinned(&self) -> &PinnedDirectory {
        &self.pinned
    }

    /// Frozen volume serial and 128-bit file ID of the pinned workspace leaf.
    #[must_use]
    pub fn file_id(&self) -> WindowsFileId {
        self.frozen_id
    }

    /// Re-verify every level of the pinned workspace against its frozen
    /// identity, name-surrogate reparse tags, link count, and sensitive
    /// attributes.
    pub fn verify(&self) -> Result<(), SecureFileError> {
        win::verify_pinned_leaf_with_policy(&self.pinned, &self.frozen_id, true)
    }
}

/// An explicit, identity-bound authorization granting workspace trust to one
/// specific verified Windows directory.
///
/// Construction requires the target directory to pass [`pin_workspace_directory`]
/// (local non-UNC volume, no name-surrogate/untagged reparse points, no
/// hardlinks, no sensitive leaf attributes, lossless Unicode ordinary path)
/// and freezes both its ordinary path and its 128-bit [`WindowsFileId`].
/// Matching against a later [`PinnedWorkspace`] requires the exact same
/// frozen directory object (never a sibling reached via `..`, a subdirectory,
/// or a recreated directory at the same path).
///
/// On POSIX the value cannot be constructed: [`Self::authorize`] returns
/// [`SecureFileError::PinDirectoryUnsupported`].
#[derive(Clone)]
pub struct TrustedWorkspaceGrant {
    #[cfg(windows)]
    ordinary_path: PathBuf,
    #[cfg(windows)]
    frozen_id: WindowsFileId,
    #[cfg(unix)]
    _never: std::convert::Infallible,
}

impl fmt::Debug for TrustedWorkspaceGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(windows)]
        {
            formatter
                .debug_struct("TrustedWorkspaceGrant")
                .field("ordinary_path", &self.ordinary_path)
                .field("frozen_id", &self.frozen_id)
                .finish()
        }
        #[cfg(unix)]
        {
            let _ = self;
            formatter.write_str("TrustedWorkspaceGrant")
        }
    }
}

#[cfg(unix)]
impl TrustedWorkspaceGrant {
    fn dead(&self) -> ! {
        match self._never {}
    }

    /// Authorize `path` for explicit workspace trust. Unsupported on POSIX.
    pub fn authorize(path: impl AsRef<Path>) -> Result<Self, SecureFileError> {
        let _ = path;
        Err(SecureFileError::PinDirectoryUnsupported)
    }

    /// Whether `pinned` refers to the exact directory object authorized here.
    #[must_use]
    pub fn matches_pinned(&self, pinned: &PinnedWorkspace) -> bool {
        let _ = pinned;
        self.dead()
    }
}

#[cfg(windows)]
impl TrustedWorkspaceGrant {
    /// Pin, validate, and freeze the exact directory identity of `path` as an
    /// explicit workspace-trust grant.
    pub fn authorize(path: impl AsRef<Path>) -> Result<Self, SecureFileError> {
        let pinned = pin_workspace_directory(path)?;
        Ok(Self {
            ordinary_path: pinned.ordinary_path().to_path_buf(),
            frozen_id: pinned.file_id(),
        })
    }

    /// Verified ordinary path frozen at authorization time.
    #[must_use]
    pub fn ordinary_path(&self) -> &Path {
        &self.ordinary_path
    }

    /// Whether `pinned` passes live re-verification and names the exact same
    /// frozen directory object (`WindowsFileId` and ordinary path) authorized
    /// by this grant.
    #[must_use]
    pub fn matches_pinned(&self, pinned: &PinnedWorkspace) -> bool {
        pinned.verify().is_ok()
            && pinned.file_id() == self.frozen_id
            && pinned.ordinary_path() == self.ordinary_path
    }
}

/// Pin and validate a local Windows workspace directory.
///
/// Opens every component from the volume root to `path` without
/// `FILE_SHARE_DELETE`, rejects name-surrogate or untagged reparse points,
/// hardlinks (`nNumberOfLinks > 1`), sensitive attribute bits (`DEVICE` on any
/// level; `HIDDEN`, `SYSTEM`, or `DEVICE` on the leaf), remote/UNC locations,
/// and verbatim paths that cannot round-trip safely to an ordinary `C:\...`
/// path, then re-verifies the entire pinned chain against the frozen file ID.
///
/// On POSIX this fails with [`SecureFileError::PinDirectoryUnsupported`].
pub fn pin_workspace_directory(path: impl AsRef<Path>) -> Result<PinnedWorkspace, SecureFileError> {
    #[cfg(unix)]
    {
        let _ = path;
        Err(SecureFileError::PinDirectoryUnsupported)
    }
    #[cfg(windows)]
    {
        win::pin_workspace_directory(path.as_ref())
    }
}

/// Validate that an already-open regular file handle satisfies Windows
/// isolation boundary rules: not a directory, not a reparse point, not
/// hardlinked (`nNumberOfLinks <= 1`), and free of sensitive attribute bits
/// (`HIDDEN`, `SYSTEM`, `DEVICE`).
///
/// On POSIX this is a no-op and returns `Ok(())`.
pub fn verify_regular_file_boundary(
    file: &File,
    path: Option<&Path>,
) -> Result<(), SecureFileError> {
    #[cfg(unix)]
    {
        let _ = (file, path);
        Ok(())
    }
    #[cfg(windows)]
    {
        win::verify_regular_file_boundary(file, path)
    }
}

// Windows primitives for pinning a mutable working directory. Some helpers are
// building blocks not yet called outside tests, so non-test builds expect the
// dead-code lint on those remaining primitives.

/// Volume serial number and 128-bit file ID of `file`
/// (`GetFileInformationByHandleEx(FileIdInfo)`).
#[cfg(windows)]
#[cfg_attr(not(test), expect(dead_code, reason = "primitive not wired yet"))]
pub(crate) fn file_id_info(file: &File) -> Result<WindowsFileId, SecureFileError> {
    win::file_id_info(file).map_err(SecureFileError::from)
}

/// `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)`.
///
/// The result is the verbatim (`\\?\`) form with links resolved, 8.3 short
/// names expanded, and on-disk letter case. A volume without a drive letter
/// fails here rather than returning a `\\?\Volume{...}` path.
#[cfg(windows)]
pub(crate) fn final_path_by_handle(file: &File) -> Result<PathBuf, SecureFileError> {
    win::final_path_by_handle(file).map_err(SecureFileError::from)
}

/// File-system name of the volume holding `file`
/// (`GetVolumeInformationByHandleW`), for example `NTFS` or `ReFS`.
#[cfg(windows)]
#[cfg_attr(not(test), expect(dead_code, reason = "primitive not wired yet"))]
pub(crate) fn volume_fs_name(file: &File) -> Result<String, SecureFileError> {
    win::volume_fs_name(file).map_err(SecureFileError::from)
}

/// Whether `file` is reached over a remote protocol
/// (`GetFileInformationByHandleEx(FileRemoteProtocolInfo)` succeeds).
#[cfg(windows)]
pub(crate) fn is_remote(file: &File) -> Result<bool, SecureFileError> {
    win::is_remote(file).map_err(SecureFileError::from)
}

/// Whether `file` is on a network location: [`is_remote`], or its final path
/// is UNC. The final path is only queried when the handle is not remote.
#[cfg(windows)]
pub(crate) fn is_network_location_by_handle(file: &File) -> Result<bool, SecureFileError> {
    network_location_lazily(|| is_remote(file), || final_path_by_handle(file))
}

#[cfg(windows)]
impl PinnedDirectory {
    /// Read-only recheck of the pin before a child process is released.
    ///
    /// The held leaf handle must have `expected` identity. Then every level
    /// of the pinned path, from the volume root to the leaf, is opened again
    /// without following a reparse point at that level. The object found at
    /// each level must be a directory, must not carry a name-surrogate
    /// reparse tag, must not be hardlinked (`nNumberOfLinks > 1`) or marked
    /// `FILE_ATTRIBUTE_DEVICE`, and must have the identity of the handle held
    /// for that level; at the leaf that is `expected`. Checking every level is
    /// what catches a parent replaced by a link to the original parent, which
    /// a single open of the full path would follow. An identity mismatch is
    /// [`io::ErrorKind::InvalidData`], a name surrogate has the `ELOOP`
    /// kind, and a non-directory is [`io::ErrorKind::NotADirectory`].
    ///
    /// Each level is opened by its full path, so this is a point-in-time
    /// check: it sees a replacement that is still in place, not one made and
    /// undone between two of its opens. The pin's sharing mode is what stops
    /// those renames where it is enforced.
    #[cfg_attr(not(test), expect(dead_code, reason = "workspace uses strict verify"))]
    pub(crate) fn verify_leaf(&self, expected: &WindowsFileId) -> Result<(), SecureFileError> {
        win::verify_pinned_leaf_with_policy(self, expected, false)
    }
}

/// Turn a `\\?\C:\...` or `\\?\UNC\server\share\...` path into the ordinary
/// `C:\...` or `\\server\share\...` form, only when that form names the same
/// thing.
///
/// The structure is checked explicitly, without trusting the Win32 path
/// normalizer to expose a difference. A drive path must be a letter, `:`,
/// and a root. A UNC path must have a non-empty server and share and a
/// root (`\\?\UNC\server\share\` at least). Every name after the prefix,
/// server and share included, must be non-empty and must not end in `.` or
/// a space (so `.` and `..` fail too), contain a `:` or any other character
/// Win32 file names cannot hold (`<>"/\|?*` and controls), or be a DOS
/// device name: the ordinary form would trim, reinterpret, or redirect
/// those. The ordinary form must then parse as that same prefix, root, and
/// names, and survive [`std::path::absolute`] unchanged. Any other
/// verbatim prefix (`\\?\Volume{...}`, `\\?\GLOBALROOT`, `\\.\`), whether
/// given directly or smuggled after `\\?\UNC\`, and a path that is not
/// verbatim fail. Every refusal is [`io::ErrorKind::InvalidInput`].
#[cfg(windows)]
pub(crate) fn ordinary_path_from_verbatim(path: &Path) -> Result<PathBuf, SecureFileError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Prefix};

    let refuse = |why: &str| SecureFileError::Io {
        message: format!("{why}: {}", path.display()),
        source: io::Error::new(io::ErrorKind::InvalidInput, why.to_owned()),
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let ascii = |unit: u16| u8::try_from(unit).ok();
    let starts_with = |prefix: &str| {
        wide.len() >= prefix.len()
            && prefix
                .bytes()
                .zip(&wide)
                .all(|(want, unit)| ascii(*unit).is_some_and(|got| got.eq_ignore_ascii_case(&want)))
    };
    let separator = u16::from(b'\\');
    // `tail` is what follows the root: `server\share\names...` for UNC,
    // `names...` for a drive.
    let (unc, tail) = if starts_with(r"\\?\UNC\") {
        (true, &wide[8..])
    } else if starts_with(r"\\?\")
        && wide
            .get(4)
            .and_then(|unit| ascii(*unit))
            .is_some_and(|letter| letter.is_ascii_alphabetic())
        && wide.get(5) == Some(&u16::from(b':'))
        && wide.get(6) == Some(&separator)
    {
        (false, &wide[7..])
    } else {
        return Err(refuse("not a verbatim drive or UNC path"));
    };
    let mut names: Vec<&[u16]> = tail.split(|unit| *unit == separator).collect();
    if unc && names.len() < 3 {
        return Err(refuse("UNC path needs a server, a share, and a root"));
    }
    // A single empty name right after the root is the root itself
    // (`C:\`, `\\server\share\`). Any other empty name is refused below.
    let root_names = if unc { 2 } else { 0 };
    if names.len() == root_names + 1 && names[root_names].is_empty() {
        names.pop();
    }
    for name in &names {
        if let Some(why) = verbatim_name_problem(name) {
            return Err(refuse(why));
        }
    }

    let ordinary: Vec<u16> = if unc {
        let mut out: Vec<u16> = r"\\".encode_utf16().collect();
        out.extend_from_slice(tail);
        out
    } else {
        wide[4..].to_vec()
    };
    let candidate = PathBuf::from(OsString::from_wide(&ordinary));
    let mut components = candidate.components();
    let prefix_matches = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => !unc,
            Prefix::UNC(server, share) => unc && !server.is_empty() && !share.is_empty(),
            _ => false,
        },
        _ => false,
    };
    if !prefix_matches || components.next() != Some(Component::RootDir) {
        return Err(refuse("ordinary form does not start with the same root"));
    }
    let mut normal_names = 0;
    for component in components {
        if !matches!(component, Component::Normal(_)) {
            return Err(refuse("ordinary form has a component that is not a name"));
        }
        normal_names += 1;
    }
    if normal_names != names.len() - root_names {
        return Err(refuse("ordinary form has a different number of names"));
    }
    let absolute = std::path::absolute(&candidate).map_err(|err| path_io(path, err))?;
    if absolute.as_os_str() != candidate.as_os_str() {
        return Err(refuse("ordinary form does not round-trip"));
    }
    Ok(candidate)
}

/// Why one name of a verbatim path cannot appear unchanged in an ordinary
/// path, or `None` when it can. A name ending in `.` or a space is trimmed
/// by Win32 (and `.` and `..` are among them); a `:` reaches a stream or a
/// drive; `<>"/\|?*` and control characters are separators, wildcards, or
/// invalid; a DOS device name reaches the device.
#[cfg(any(windows, test))]
fn verbatim_name_problem(name: &[u16]) -> Option<&'static str> {
    let Some(&last) = name.last() else {
        return Some("empty path component");
    };
    if last == u16::from(b'.') || last == u16::from(b' ') {
        return Some("path component ends in a dot or a space");
    }
    if name.contains(&u16::from(b':')) {
        return Some("path component contains a colon");
    }
    let special = |unit: u16| unit < 0x20 || br#"<>"/\|?*"#.iter().any(|b| unit == u16::from(*b));
    if name.iter().any(|unit| special(*unit)) {
        return Some("path component contains a character Win32 file names cannot hold");
    }
    let Ok(decoded) = String::from_utf16(name) else {
        return Some("path component contains an unpaired UTF-16 surrogate");
    };
    if is_reserved_dos_name(&decoded) {
        return Some("path component is a DOS device name");
    }
    None
}

fn path_io(path: &Path, source: io::Error) -> SecureFileError {
    let detail = source.to_string();
    SecureFileError::Io {
        message: format!("{detail}: {}", path.display()),
        source,
    }
}

#[cfg(windows)]
fn with_path(path: &Path, source: io::Error, what: &str) -> SecureFileError {
    SecureFileError::Io {
        message: format!("{what}: {}", path.display()),
        source,
    }
}

/// Kind of `ELOOP`. `ErrorKind::FilesystemLoop` is still unstable, so the value
/// comes from the OS error std already maps, and the error we return does not
/// keep that raw code.
#[cfg(any(windows, test))]
fn filesystem_loop_kind() -> io::ErrorKind {
    #[cfg(unix)]
    let code = rustix::io::Errno::LOOP.raw_os_error();
    #[cfg(windows)]
    let code = windows_sys::Win32::Foundation::ERROR_CANT_RESOLVE_FILENAME as i32;
    io::Error::from_raw_os_error(code).kind()
}

#[cfg(windows)]
fn eloop(path: &Path) -> SecureFileError {
    let source = io::Error::new(filesystem_loop_kind(), "Too many levels of symbolic links");
    with_path(path, source, "Too many levels of symbolic links")
}

#[cfg(windows)]
fn eisdir(path: &Path) -> SecureFileError {
    let source = io::Error::new(io::ErrorKind::IsADirectory, "Is a directory");
    with_path(path, source, "Is a directory")
}

#[cfg(windows)]
fn enotdir(path: &Path) -> SecureFileError {
    let source = io::Error::new(io::ErrorKind::NotADirectory, "Not a directory");
    with_path(path, source, "Not a directory")
}

#[cfg(windows)]
fn eperm(path: Option<&Path>) -> SecureFileError {
    let source = io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Operation not permitted: not the owner of the file",
    );
    let message = match path {
        Some(path) => format!(
            "Operation not permitted: not the owner of the file: {}",
            path.display()
        ),
        None => "Operation not permitted: not the owner of the file".to_owned(),
    };
    SecureFileError::Io { message, source }
}

#[cfg(unix)]
mod posix {
    use std::fs::{self, File};
    use std::io;
    use std::path::Path;

    use super::{
        OpenFlags, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE, SecureFileError, SecureTarget,
        StatSnapshot, path_io,
    };

    pub(super) fn current_user_id(effective: bool) -> u32 {
        if effective {
            rustix::process::geteuid().as_raw()
        } else {
            rustix::process::getuid().as_raw()
        }
    }

    /// `uid_t` and `mode_t` are `u32` on Linux and `mode_t` is `u16` on macOS.
    fn as_u32(value: impl Into<u64>) -> u32 {
        u32::try_from(value.into()).unwrap_or(u32::MAX)
    }

    fn mode_bits(mode: u32) -> rustix::fs::Mode {
        // `RawMode` is `u32` on Linux and `u16` on macOS.
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
        let raw = mode as rustix::fs::RawMode;
        rustix::fs::Mode::from_raw_mode(raw)
    }

    pub(super) fn open_nofollow(
        path: &Path,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<File, SecureFileError> {
        let oflags = rustix::fs::OFlags::from_bits_truncate(flags.bits())
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC;
        let owned = rustix::fs::open(path, oflags, mode_bits(mode))
            .map_err(|err| path_io(path, io::Error::from(err)))?;
        Ok(File::from(owned))
    }

    pub(super) fn fsync_directory(path: &Path) -> Result<(), SecureFileError> {
        let owned = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|err| path_io(path, io::Error::from(err)))?;
        rustix::fs::fsync(&owned).map_err(|err| path_io(path, io::Error::from(err)))?;
        Ok(())
    }

    fn snapshot(
        target: SecureTarget<'_>,
        st: Option<StatSnapshot>,
    ) -> Result<StatSnapshot, SecureFileError> {
        if let Some(st) = st {
            return Ok(st);
        }
        let info = match target {
            SecureTarget::File(file) => rustix::fs::fstat(file)
                .map_err(|err| SecureFileError::from(io::Error::from(err)))?,
            SecureTarget::Path(path) => {
                rustix::fs::stat(path).map_err(|err| path_io(path, io::Error::from(err)))?
            }
        };
        Ok(StatSnapshot {
            uid: as_u32(info.st_uid),
            mode: as_u32(info.st_mode),
        })
    }

    pub(super) fn private_problem(
        target: SecureTarget<'_>,
        st: Option<StatSnapshot>,
        effective: bool,
    ) -> Result<Option<super::PrivateProblem>, SecureFileError> {
        let info = snapshot(target, st)?;
        if info.uid != current_user_id(effective) {
            return Ok(Some(super::PrivateProblem::Owner));
        }
        // `S_IMODE(mode) & 0o077`. The file-type and set-id bits are outside `0o077`.
        if info.mode & 0o077 != 0 {
            return Ok(Some(super::PrivateProblem::Mode));
        }
        Ok(None)
    }

    pub(super) fn owned_by_current_user(
        target: SecureTarget<'_>,
        st: Option<StatSnapshot>,
        effective: bool,
    ) -> Result<bool, SecureFileError> {
        let info = snapshot(target, st)?;
        Ok(info.uid == current_user_id(effective))
    }

    pub(super) fn make_private(path: &Path, mode: Option<u32>) -> Result<(), SecureFileError> {
        let mode = match mode {
            Some(mode) => mode,
            None => {
                if fs::metadata(path).is_ok_and(|meta| meta.is_dir()) {
                    PRIVATE_DIR_MODE
                } else {
                    PRIVATE_FILE_MODE
                }
            }
        };
        rustix::fs::chmod(path, mode_bits(mode))
            .map_err(|err| path_io(path, io::Error::from(err)))?;
        Ok(())
    }

    pub(super) fn make_private_fd(file: &File, mode: u32) -> Result<(), SecureFileError> {
        rustix::fs::fchmod(file, mode_bits(mode))
            .map_err(|err| SecureFileError::from(io::Error::from(err)))?;
        Ok(())
    }

    pub(super) fn replace(src: &Path, dst: &Path) -> Result<(), SecureFileError> {
        fs::rename(src, dst).map_err(|err| SecureFileError::Io {
            message: format!("replace {} -> {}: {err}", src.display(), dst.display()),
            source: err,
        })
    }
}

/// Windows link and DACL decisions. Linux tests run these directly. The Win32
/// calls that feed them are `cfg(windows)` and are not executed here.
#[cfg(any(windows, test))]
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
#[cfg(any(windows, test))]
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_DEVICE: u32 = 0x0000_0040;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const SENSITIVE_LEAF_ATTRIBUTES: u32 =
    FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_DEVICE;
#[cfg(any(windows, test))]
const S_IFMT: u32 = 0o170000;
#[cfg(any(windows, test))]
const S_IFLNK: u32 = 0o120000;
#[cfg(any(windows, test))]
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
#[cfg(any(windows, test))]
const ACCESS_DENIED_ACE_TYPE: u8 = 0x1;
#[cfg(any(windows, test))]
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x9;
#[cfg(any(windows, test))]
const INHERIT_ONLY_ACE: u8 = 0x8;
#[cfg(any(windows, test))]
const SID_SYSTEM: &str = "S-1-5-18";
#[cfg(any(windows, test))]
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
#[cfg(any(windows, test))]
const SID_OWNER_RIGHTS: &str = "S-1-3-4";

#[cfg(any(windows, test))]
#[derive(Clone)]
struct AceRecord {
    ace_type: u8,
    flags: u8,
    mask: u32,
    sid: String,
}

#[cfg(any(windows, test))]
fn is_link_reparse_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT
}

#[cfg(any(windows, test))]
fn classify_windows_link(mode: u32, file_attributes: u32, reparse_tag: u32) -> bool {
    if mode & S_IFMT == S_IFLNK {
        return true;
    }
    if file_attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return false;
    }
    is_link_reparse_tag(reparse_tag)
}

#[cfg(any(windows, test))]
fn is_deny_ace(ace_type: u8) -> bool {
    matches!(ace_type, 0x1 | 0x6 | 0xA | 0xC)
}

#[cfg(any(windows, test))]
fn is_sacl_ace(ace_type: u8) -> bool {
    matches!(
        ace_type,
        0x2 | 0x3 | 0x7 | 0x8 | 0xD | 0xE | 0xF | 0x10 | 0x11 | 0x12 | 0x13 | 0x14
    )
}

#[cfg(any(windows, test))]
fn sid_in(sid: &str, set: &[String]) -> bool {
    set.iter().any(|item| item == sid)
}

/// `None` when the descriptor is private.
///
/// `aces == None` is a NULL DACL (everyone). An empty slice is an empty DACL
/// (nobody granted). Inherit-only ACEs are ignored for a file and counted for
/// a directory. Deny and audit ACEs are skipped. Any other ACE type fails closed.
#[cfg(any(windows, test))]
fn acl_problem(
    owner_sid: &str,
    aces: Option<&[AceRecord]>,
    directory: bool,
    owner_sids: &[String],
    trusted_sids: &[String],
) -> Option<PrivateProblem> {
    if !sid_in(owner_sid, owner_sids) {
        return Some(PrivateProblem::Owner);
    }
    let Some(aces) = aces else {
        return Some(PrivateProblem::Mode);
    };
    for ace in aces {
        if ace.flags & INHERIT_ONLY_ACE != 0 && !directory {
            continue;
        }
        if is_deny_ace(ace.ace_type) || is_sacl_ace(ace.ace_type) {
            continue;
        }
        if ace.ace_type == ACCESS_ALLOWED_ACE_TYPE
            || ace.ace_type == ACCESS_ALLOWED_CALLBACK_ACE_TYPE
        {
            if ace.mask != 0 && !sid_in(&ace.sid, trusted_sids) {
                return Some(PrivateProblem::Mode);
            }
            continue;
        }
        return Some(PrivateProblem::Mode);
    }
    None
}

/// Name-surrogate bit of a reparse tag (bit 29).
///
/// `IsReparseTagNameSurrogate` in `winnt.h` is a macro, so `windows-sys` has
/// no symbol for it. A set bit means the reparse point names another object,
/// the way a symlink, junction, or volume mount point does.
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;

/// `IsReparseTagNameSurrogate`: whether `tag` redirects to another name.
///
/// True for `IO_REPARSE_TAG_SYMLINK`, `IO_REPARSE_TAG_MOUNT_POINT` (junctions
/// and volume mount points), WSL symlinks, and silo global links. False for
/// cloud-file placeholders, deduplication, compression, and `0`. This is wider
/// than [`is_link_reparse_tag`], which only names the first two tags.
const fn is_name_surrogate_reparse_tag(tag: u32) -> bool {
    tag & REPARSE_TAG_NAME_SURROGATE != 0
}

/// Evaluate whether a Windows directory handle violates isolation boundaries.
///
/// Every level rejects name-surrogate reparse points, untagged reparse points
/// (`FILE_ATTRIBUTE_REPARSE_POINT` with tag `0`), hardlink aliases
/// (`nNumberOfLinks > 1`), and `FILE_ATTRIBUTE_DEVICE`. When `enforce_leaf_attributes`
/// is `true` (used on the leaf workspace directory), `FILE_ATTRIBUTE_HIDDEN`
/// and `FILE_ATTRIBUTE_SYSTEM` are also refused while standard OS ancestors
/// such as the volume root (`C:\`) or `AppData` remain traversable.
#[must_use]
pub const fn classify_windows_directory_boundary(
    info: WindowsHandleBoundaryInfo,
    enforce_leaf_attributes: bool,
) -> Option<WindowsBoundaryViolation> {
    if is_name_surrogate_reparse_tag(info.reparse_tag)
        || (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 && info.reparse_tag == 0)
    {
        return Some(WindowsBoundaryViolation::ReparsePoint {
            tag: info.reparse_tag,
        });
    }
    if info.number_of_links > 1 {
        return Some(WindowsBoundaryViolation::HardLink {
            links: info.number_of_links,
        });
    }
    let sensitive_mask = if enforce_leaf_attributes {
        SENSITIVE_LEAF_ATTRIBUTES
    } else {
        FILE_ATTRIBUTE_DEVICE
    };
    let sensitive = info.file_attributes & sensitive_mask;
    if sensitive != 0 {
        return Some(WindowsBoundaryViolation::SensitiveAttributes {
            attributes: sensitive,
        });
    }
    None
}

/// Evaluate whether a Windows regular-file handle violates strict isolation
/// boundaries: any reparse point, any hardlink (`nNumberOfLinks > 1`), or any
/// sensitive attribute bit (`HIDDEN`, `SYSTEM`, `DEVICE`).
#[must_use]
pub const fn classify_windows_file_boundary(
    info: WindowsHandleBoundaryInfo,
) -> Option<WindowsBoundaryViolation> {
    if info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || is_name_surrogate_reparse_tag(info.reparse_tag)
    {
        return Some(WindowsBoundaryViolation::ReparsePoint {
            tag: info.reparse_tag,
        });
    }
    if info.number_of_links > 1 {
        return Some(WindowsBoundaryViolation::HardLink {
            links: info.number_of_links,
        });
    }
    let sensitive = info.file_attributes & SENSITIVE_LEAF_ATTRIBUTES;
    if sensitive != 0 {
        return Some(WindowsBoundaryViolation::SensitiveAttributes {
            attributes: sensitive,
        });
    }
    None
}

/// Volume serial number and 128-bit file ID of an open file
/// (`GetFileInformationByHandleEx(FileIdInfo)`).
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsFileId {
    /// 64-bit volume serial number.
    pub volume_serial: u64,
    /// `FILE_ID_128.Identifier`, the 128-bit ID in little-endian byte order.
    pub file_id: [u8; 16],
}

#[cfg(any(windows, test))]
impl WindowsFileId {
    /// `(volume serial, low 64 bits of the file ID)`.
    ///
    /// NTFS file IDs are 64-bit references zero-extended to 128 bits. ReFS
    /// can use the high half. A non-zero high half cannot be represented in a
    /// 64-bit pair without collisions, so it is an
    /// [`io::ErrorKind::Unsupported`] error rather than a truncated value.
    pub(crate) fn identity_pair(&self) -> Result<(u64, u64), SecureFileError> {
        let (low, high) = self.file_id.split_at(8);
        if high.iter().any(|byte| *byte != 0) {
            return Err(SecureFileError::Io {
                message: "file ID uses more than 64 bits; this volume cannot be identified by a 64-bit pair".to_owned(),
                source: io::Error::new(
                    io::ErrorKind::Unsupported,
                    "file ID uses more than 64 bits",
                ),
            });
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(low);
        Ok((self.volume_serial, u64::from_le_bytes(bytes)))
    }
}

/// Whether a volume with this file-system name gives the full pinning
/// guarantee: stable 64-bit file IDs and enforced sharing modes on directory
/// handles.
///
/// Only NTFS qualifies. ReFS (including Dev Drive) may need 128-bit IDs; FAT
/// and exFAT IDs are not stable across renames; anything else is unknown.
/// A `false` answer grades a warning ("best-effort pin"). It is not a reason
/// to refuse.
#[cfg(any(windows, test))]
#[cfg_attr(not(test), expect(dead_code, reason = "primitive not wired yet"))]
fn filesystem_gives_full_pin(filesystem_name: &str) -> bool {
    filesystem_name.eq_ignore_ascii_case("NTFS")
}

/// Whether `path` is a UNC path: `\\?\UNC\server\share\...` or
/// `\\server\share\...`. `\\?\C:\`, `\\.\device`, and `\\?\Volume{...}` are
/// not UNC. This is a string check and touches nothing.
#[cfg(any(windows, test))]
fn is_unc_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_sep = |byte: u8| byte == b'\\' || byte == b'/';
    if bytes.len() >= 8
        && is_sep(bytes[0])
        && is_sep(bytes[1])
        && bytes[2] == b'?'
        && is_sep(bytes[3])
        && bytes[4..7].eq_ignore_ascii_case(b"UNC")
        && is_sep(bytes[7])
    {
        return true;
    }
    bytes.len() > 2
        && is_sep(bytes[0])
        && is_sep(bytes[1])
        && bytes[2] != b'?'
        && bytes[2] != b'.'
        && !is_sep(bytes[2])
}

/// One answer to "is this a network location": the handle reported a remote
/// protocol, or the final path is UNC.
#[cfg(any(windows, test))]
fn is_network_location(final_path: &Path, remote_protocol: bool) -> bool {
    remote_protocol || is_unc_path(final_path)
}

/// [`is_network_location`] with both inputs fetched on demand. A remote
/// protocol answers the question, so the final path is not asked for: on a
/// share that allows traversal but not listing of a parent, that query can
/// fail even though the location is known to be remote.
#[cfg(any(windows, test))]
fn network_location_lazily<E>(
    remote_protocol: impl FnOnce() -> Result<bool, E>,
    final_path: impl FnOnce() -> Result<PathBuf, E>,
) -> Result<bool, E> {
    if remote_protocol()? {
        return Ok(true);
    }
    Ok(is_network_location(&final_path()?, false))
}

/// Whether one path component is a DOS device name (`CON`, `NUL`, `COM1`,
/// `LPT¹`, `CONIN$`, ...). The name before the first `.`, with trailing
/// spaces removed, is compared case-insensitively, so `nul.txt` and `CON .x`
/// count as well.
#[cfg(any(windows, test))]
fn is_reserved_dos_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(tail) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = tail.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Win32 CreateFile, GetFileInformationByHandle(Ex) (attribute tag, BY_HANDLE_FILE_INFORMATION link count, FileIdInfo, FileRemoteProtocolInfo), GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, security-descriptor, and token calls have no safe wrapper in this workspace. The private/link/surrogate/boundary decisions are the safe acl_problem, classify_windows_link, is_name_surrogate_reparse_tag, classify_windows_directory_boundary, and classify_windows_file_boundary functions."
)]
mod win {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::mem::{self, ManuallyDrop, offset_of};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Component, Path, PathBuf};
    use std::ptr;
    use std::sync::OnceLock;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
        ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree, MAX_PATH,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACCESS_ALLOWED_CALLBACK_ACE, ACCESS_DENIED_ACE, ACE_HEADER, ACL,
        ACL_REVISION, AddAccessAllowedAceEx, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
        GetAce, GetLengthSid, GetTokenInformation, INHERIT_ONLY_ACE, InitializeAcl,
        OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TokenOwner, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_TAG_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_ID_INFO,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_REMOTE_PROTOCOL_INFO,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
        FileAttributeTagInfo, FileIdInfo, FileRemoteProtocolInfo, FindClose, FindFirstFileW,
        FlushFileBuffers, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, MOVEFILE_REPLACE_EXISTING,
        MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, ReOpenFile, SYNCHRONIZE,
        VOLUME_NAME_DOS, WIN32_FIND_DATAW, WRITE_DAC,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::core::PWSTR;

    use super::{
        AceRecord, OpenFlags, PinnedDirectory, PinnedWorkspace, PrivateProblem, SID_ADMINISTRATORS,
        SID_OWNER_RIGHTS, SID_SYSTEM, SecureFileError, SecureTarget, WindowsBoundaryViolation,
        WindowsFileId, WindowsHandleBoundaryInfo, acl_problem, classify_windows_directory_boundary,
        classify_windows_file_boundary, eisdir, eloop, enotdir, eperm, is_link_reparse_tag,
        path_io,
    };

    const S_IWRITE: u32 = 0o200;
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    /// `SECURITY_MAX_SID_SIZE`.
    const MAX_SID_BYTES: usize = 68;
    const MAX_TOKEN_BYTES: u32 = 65_536;

    const _: () = {
        use windows_sys::Win32::System::SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
            IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
        };
        assert!(super::IO_REPARSE_TAG_SYMLINK == IO_REPARSE_TAG_SYMLINK);
        assert!(super::IO_REPARSE_TAG_MOUNT_POINT == IO_REPARSE_TAG_MOUNT_POINT);
        {
            use super::is_name_surrogate_reparse_tag as surrogate;
            use windows_sys::Win32::System::SystemServices::{
                IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_6,
                IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_GLOBAL_REPARSE, IO_REPARSE_TAG_ONEDRIVE,
                IO_REPARSE_TAG_WCI_LINK, IO_REPARSE_TAG_WOF,
            };
            assert!(surrogate(IO_REPARSE_TAG_SYMLINK));
            assert!(surrogate(IO_REPARSE_TAG_MOUNT_POINT));
            assert!(surrogate(IO_REPARSE_TAG_WCI_LINK));
            assert!(surrogate(IO_REPARSE_TAG_GLOBAL_REPARSE));
            assert!(!surrogate(IO_REPARSE_TAG_CLOUD));
            assert!(!surrogate(IO_REPARSE_TAG_CLOUD_6));
            assert!(!surrogate(IO_REPARSE_TAG_ONEDRIVE));
            assert!(!surrogate(IO_REPARSE_TAG_DEDUP));
            assert!(!surrogate(IO_REPARSE_TAG_WOF));
            assert!(!surrogate(IO_REPARSE_TAG_APPEXECLINK));
        }
        assert!(MAX_PATH == 260);
        assert!(FILE_NAME_NORMALIZED == 0 && VOLUME_NAME_DOS == 0);
        assert!(FileIdInfo == 18 && FileRemoteProtocolInfo == 13);
        assert!(mem::size_of::<FILE_ID_INFO>() == 24);
        assert!(super::ACCESS_ALLOWED_ACE_TYPE as u32 == ACCESS_ALLOWED_ACE_TYPE);
        assert!(super::ACCESS_DENIED_ACE_TYPE as u32 == ACCESS_DENIED_ACE_TYPE);
        assert!(super::ACCESS_ALLOWED_CALLBACK_ACE_TYPE as u32 == ACCESS_ALLOWED_CALLBACK_ACE_TYPE);
        assert!(
            super::FILE_ATTRIBUTE_HIDDEN
                == windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN
        );
        assert!(
            super::FILE_ATTRIBUTE_SYSTEM
                == windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SYSTEM
        );
        assert!(
            super::FILE_ATTRIBUTE_DEVICE
                == windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DEVICE
        );
        assert!(
            super::FILE_ATTRIBUTE_REPARSE_POINT
                == windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        );
        assert!(
            super::FILE_ATTRIBUTE_DIRECTORY
                == windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY
        );
        assert!(FILE_ATTRIBUTE_READONLY == 1);
        assert!(FILE_ATTRIBUTE_NORMAL == 0x80);
        assert!(offset_of!(ACCESS_ALLOWED_ACE, SidStart) == 8);
        assert!(
            offset_of!(ACCESS_ALLOWED_ACE, SidStart) == offset_of!(ACCESS_DENIED_ACE, SidStart)
        );
        assert!(
            offset_of!(ACCESS_ALLOWED_ACE, SidStart)
                == offset_of!(ACCESS_ALLOWED_CALLBACK_ACE, SidStart)
        );
        assert!(FILE_GENERIC_WRITE == 0x0012_0116);
        assert!(FILE_WRITE_DATA == 2);
        assert!(GENERIC_READ == 0x8000_0000);
        assert!(GENERIC_WRITE == 0x4000_0000);
        assert!(FILE_ALL_ACCESS == 0x001F_01FF);
        assert!(READ_CONTROL == 0x0002_0000);
        assert!(WRITE_DAC == 0x0004_0000);
        assert!(FILE_FLAG_OPEN_REPARSE_POINT == 0x0020_0000);
        assert!(FILE_FLAG_BACKUP_SEMANTICS == 0x0200_0000);
        assert!(ERROR_ACCESS_DENIED == 5);
        assert!(ERROR_SHARING_VIOLATION == 32);
        assert!(MOVEFILE_REPLACE_EXISTING == 1);
        assert!(CREATE_NEW == 1 && OPEN_EXISTING == 3 && OPEN_ALWAYS == 4);
        assert!(OBJECT_INHERIT_ACE == 1 && CONTAINER_INHERIT_ACE == 2);
        assert!(INHERIT_ONLY_ACE == 8);
        assert!(super::INHERIT_ONLY_ACE as u32 == INHERIT_ONLY_ACE);
        assert!(ACL_REVISION == 2);
        assert!(TOKEN_QUERY == 8 && TokenUser == 1 && TokenOwner == 4);
        assert!(SE_FILE_OBJECT == 1);
        assert!(OWNER_SECURITY_INFORMATION == 1 && DACL_SECURITY_INFORMATION == 4);
        assert!(PROTECTED_DACL_SECURITY_INFORMATION == 0x8000_0000);
        assert!(
            offset_of!(ACCESS_ALLOWED_ACE, SidStart) == offset_of!(ACE_HEADER, AceType) + 8
                || offset_of!(ACCESS_ALLOWED_ACE, SidStart) == 8
        );
    };

    struct WinHandle(HANDLE);

    impl WinHandle {
        fn into_file(self) -> File {
            let handle = ManuallyDrop::new(self);
            // SAFETY: CreateFileW/ReOpenFile returned this handle. ManuallyDrop
            // skips CloseHandle so the File is the sole owner.
            unsafe { File::from_raw_handle(handle.0) }
        }
    }

    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: this module owns the handle and has not moved it into a File.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct FindHandle(HANDLE);

    impl Drop for FindHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: FindFirstFileW returned this search handle.
                unsafe {
                    FindClose(self.0);
                }
            }
        }
    }

    struct LocalFreeGuard(PSECURITY_DESCRIPTOR);

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct LocalWide(PWSTR);

    impl Drop for LocalWide {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: ConvertSidToStringSidW allocated this wide string.
                unsafe {
                    LocalFree(self.0.cast());
                }
            }
        }
    }

    struct OwnedSid {
        data: [u8; MAX_SID_BYTES],
        len: usize,
    }

    impl OwnedSid {
        fn as_psid(&self) -> PSID {
            self.data.as_ptr().cast_mut().cast()
        }
    }

    struct UserSid {
        text: String,
        bytes: OwnedSid,
    }

    fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains an interior NUL",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    fn wide_to_string(ptr: *const u16) -> io::Result<String> {
        if ptr.is_null() {
            return Ok(String::new());
        }
        let mut len = 0usize;
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated wide string,
        // freed by the caller after this read. The scan stops at 256 units.
        let units = unsafe {
            while len < 256 && *ptr.add(len) != 0 {
                len += 1;
            }
            if len == 256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SID string is unexpectedly long",
                ));
            }
            std::slice::from_raw_parts(ptr, len)
        };
        String::from_utf16(units)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID string is not Unicode"))
    }

    fn sid_to_string(psid: PSID) -> io::Result<String> {
        if psid.is_null() {
            return Ok(String::new());
        }
        let mut raw: PWSTR = ptr::null_mut();
        // SAFETY: psid is a SID returned by GetTokenInformation or GetSecurityInfo
        // and still allocated. The wide string is freed by LocalWide.
        let ok = unsafe { ConvertSidToStringSidW(psid, &mut raw) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = LocalWide(raw);
        wide_to_string(raw)
    }

    fn copy_sid(psid: PSID) -> io::Result<OwnedSid> {
        if psid.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SID is null"));
        }
        // SAFETY: psid is a live SID. GetLengthSid only reads it.
        let len = unsafe { GetLengthSid(psid) } as usize;
        if len == 0 || len > MAX_SID_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SID length is not usable",
            ));
        }
        let mut owned = OwnedSid {
            data: [0; MAX_SID_BYTES],
            len,
        };
        // SAFETY: GetLengthSid reported `len` bytes, which fit in `owned.data`.
        // The source and destination do not overlap.
        unsafe {
            ptr::copy_nonoverlapping(psid.cast::<u8>(), owned.data.as_mut_ptr(), len);
        }
        Ok(owned)
    }

    fn read_token_sid(class: i32) -> io::Result<UserSid> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess is the pseudo-handle. OpenProcessToken
        // writes a real handle we close via WinHandle.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token = WinHandle(token);
        let mut needed = 0u32;
        // SAFETY: a null buffer with a zero length is the size query. The
        // BOOL failure is expected; `needed` is the result.
        unsafe {
            GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > MAX_TOKEN_BYTES {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: `buffer` is large enough for `needed` and aligned for a pointer.
        let ok = unsafe {
            GetTokenInformation(
                token,
                class,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * mem::size_of::<u64>()) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // TOKEN_USER and TOKEN_OWNER both start with the SID pointer.
        // SAFETY: GetTokenInformation wrote that structure at the start of
        // `buffer`. The SID remains valid until `buffer` drops, which is after
        // the copy below.
        let psid = unsafe { *buffer.as_ptr().cast::<PSID>() };
        let text = sid_to_string(psid)?;
        let bytes = copy_sid(psid)?;
        Ok(UserSid { text, bytes })
    }

    #[cfg(test)]
    pub(super) fn handle_is_inheritable(file: &File) -> io::Result<bool> {
        use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
        let mut flags = 0u32;
        // SAFETY: `file` is open. GetHandleInformation only reads the inherit bit.
        let ok = unsafe { GetHandleInformation(file.as_raw_handle(), &mut flags) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(flags & HANDLE_FLAG_INHERIT != 0)
        }
    }

    fn user_sid() -> io::Result<&'static UserSid> {
        static CACHE: OnceLock<UserSid> = OnceLock::new();
        if let Some(sid) = CACHE.get() {
            return Ok(sid);
        }
        let sid = read_token_sid(TokenUser)?;
        Ok(CACHE.get_or_init(|| sid))
    }

    fn owner_sids() -> io::Result<&'static Vec<String>> {
        static CACHE: OnceLock<Vec<String>> = OnceLock::new();
        if let Some(sids) = CACHE.get() {
            return Ok(sids);
        }
        let mut sids = vec![user_sid()?.text.clone()];
        if let Ok(owner) = read_token_sid(TokenOwner)
            && !sids.iter().any(|sid| sid == &owner.text)
        {
            sids.push(owner.text);
        }
        Ok(CACHE.get_or_init(|| sids))
    }

    fn trusted_sids() -> io::Result<&'static Vec<String>> {
        static CACHE: OnceLock<Vec<String>> = OnceLock::new();
        if let Some(sids) = CACHE.get() {
            return Ok(sids);
        }
        let mut sids = owner_sids()?.clone();
        for extra in [SID_SYSTEM, SID_ADMINISTRATORS, SID_OWNER_RIGHTS] {
            if !sids.iter().any(|sid| sid == extra) {
                sids.push(extra.to_owned());
            }
        }
        Ok(CACHE.get_or_init(|| sids))
    }

    pub(super) fn current_user_id(_effective: bool) -> Result<String, SecureFileError> {
        user_sid()
            .map(|sid| sid.text.clone())
            .map_err(SecureFileError::from)
    }

    fn create_file(
        path: &Path,
        access: u32,
        share: u32,
        disposition: u32,
        flags: u32,
    ) -> io::Result<WinHandle> {
        let wide = wide_path(path)?;
        // SAFETY: `wide` is NUL-terminated. A null security descriptor makes
        // the handle non-inheritable. Failure returns INVALID_HANDLE_VALUE.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                ptr::null(),
                disposition,
                flags,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(WinHandle(handle))
        }
    }

    fn attributes_and_tag(handle: HANDLE) -> io::Result<(u32, u32)> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: `handle` is open and `info` is writable for the call.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.FileAttributes & super::FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            Ok((info.FileAttributes, 0))
        } else {
            Ok((info.FileAttributes, info.ReparseTag))
        }
    }

    fn handle_boundary_info(handle: HANDLE) -> io::Result<WindowsHandleBoundaryInfo> {
        let (attrs, tag) = attributes_and_tag(handle)?;
        let mut by_handle = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `handle` is open and `by_handle` is a writable struct.
        let ok = unsafe { GetFileInformationByHandle(handle, &mut by_handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(WindowsHandleBoundaryInfo {
            file_attributes: attrs | by_handle.dwFileAttributes,
            reparse_tag: tag,
            number_of_links: by_handle.nNumberOfLinks,
        })
    }

    fn boundary_violation_error(
        path: Option<&Path>,
        violation: WindowsBoundaryViolation,
    ) -> SecureFileError {
        match violation {
            WindowsBoundaryViolation::ReparsePoint { .. } => match path {
                Some(path) => eloop(path),
                None => SecureFileError::from(io::Error::new(
                    super::filesystem_loop_kind(),
                    "Too many levels of symbolic links",
                )),
            },
            WindowsBoundaryViolation::HardLink { links } => {
                let what = format!("refusing hardlinked object (nNumberOfLinks={links})");
                let source = io::Error::new(io::ErrorKind::PermissionDenied, what.clone());
                match path {
                    Some(path) => super::with_path(path, source, &what),
                    None => SecureFileError::Io {
                        message: what,
                        source,
                    },
                }
            }
            WindowsBoundaryViolation::SensitiveAttributes { attributes } => {
                let what =
                    format!("refusing object with sensitive Windows attributes ({attributes:#x})");
                let source = io::Error::new(io::ErrorKind::PermissionDenied, what.clone());
                match path {
                    Some(path) => super::with_path(path, source, &what),
                    None => SecureFileError::Io {
                        message: what,
                        source,
                    },
                }
            }
        }
    }

    pub(super) fn verify_regular_file_boundary(
        file: &File,
        path: Option<&Path>,
    ) -> Result<(), SecureFileError> {
        let info = handle_boundary_info(file.as_raw_handle()).map_err(|err| map_io(path, err))?;
        if let Some(violation) = classify_windows_file_boundary(info) {
            return Err(boundary_violation_error(path, violation));
        }
        if info.file_attributes & super::FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(match path {
                Some(path) => eisdir(path),
                None => SecureFileError::from(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    "Is a directory",
                )),
            });
        }
        Ok(())
    }

    struct Found {
        attrs: u32,
        tag: u32,
    }

    fn find_attributes(path: &Path) -> io::Result<Found> {
        let wide = wide_path(path)?;
        let mut data = WIN32_FIND_DATAW::default();
        // SAFETY: `wide` is NUL-terminated and `data` is writable.
        let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let _close = FindHandle(handle);
        let attrs = data.dwFileAttributes;
        let tag = if attrs & super::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            data.dwReserved0
        } else {
            0
        };
        Ok(Found { attrs, tag })
    }

    fn access_mode(flags: OpenFlags) -> u32 {
        flags.bits()
            & (OpenFlags::RDONLY.bits() | OpenFlags::WRONLY.bits() | OpenFlags::RDWR.bits())
    }

    fn access_mask(flags: OpenFlags) -> u32 {
        let mode = access_mode(flags);
        if mode == OpenFlags::WRONLY.bits() {
            GENERIC_WRITE
        } else if mode == OpenFlags::RDWR.bits() {
            GENERIC_READ | GENERIC_WRITE
        } else {
            GENERIC_READ
        }
    }

    fn append_adjusted(access: u32) -> u32 {
        (access & !GENERIC_WRITE) | (FILE_GENERIC_WRITE & !FILE_WRITE_DATA)
    }

    pub(super) fn open_nofollow(
        path: &Path,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<File, SecureFileError> {
        let mut access = access_mask(flags);
        if flags.contains(OpenFlags::APPEND)
            && access & GENERIC_WRITE != 0
            && !flags.contains(OpenFlags::TRUNC)
        {
            access = append_adjusted(access);
        }
        let disposition = if flags.contains(OpenFlags::CREAT) && flags.contains(OpenFlags::EXCL) {
            CREATE_NEW
        } else if flags.contains(OpenFlags::CREAT) {
            OPEN_ALWAYS
        } else {
            OPEN_EXISTING
        };
        let attributes = if flags.contains(OpenFlags::CREAT) && mode & S_IWRITE == 0 {
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
        let handle = match create_file(
            path,
            access,
            SHARE_ALL,
            disposition,
            attributes | FILE_FLAG_OPEN_REPARSE_POINT,
        ) {
            Ok(handle) => handle,
            Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                if let Ok(found) = find_attributes(path) {
                    if super::classify_windows_link(0, found.attrs, found.tag) {
                        return Err(eloop(path));
                    }
                    if found.attrs & super::FILE_ATTRIBUTE_DIRECTORY != 0 {
                        return Err(eisdir(path));
                    }
                }
                return Err(path_io(path, err));
            }
            Err(err) => return Err(path_io(path, err)),
        };
        let file = handle.into_file();
        let (attrs, tag) =
            attributes_and_tag(file.as_raw_handle()).map_err(|err| path_io(path, err))?;
        if is_link_reparse_tag(tag) {
            return Err(eloop(path));
        }
        if attrs & super::FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(eisdir(path));
        }
        if flags.contains(OpenFlags::TRUNC) && access_mode(flags) != OpenFlags::RDONLY.bits() {
            file.set_len(0).map_err(|err| path_io(path, err))?;
        }
        Ok(file)
    }

    pub(super) fn fsync_directory(path: &Path) -> Result<(), SecureFileError> {
        let handle = create_file(
            path,
            GENERIC_WRITE,
            SHARE_ALL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        )
        .map_err(|err| path_io(path, err))?;
        // SAFETY: `handle` is open for write. FlushFileBuffers is the directory
        // durability call. The error is captured before Drop closes the handle.
        let ok = unsafe { FlushFileBuffers(handle.0) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            drop(handle);
            return Err(path_io(path, err));
        }
        Ok(())
    }

    struct SecurityInfo {
        owner: String,
        aces: Option<Vec<AceRecord>>,
    }

    fn read_security(handle: HANDLE) -> io::Result<SecurityInfo> {
        let mut owner: PSID = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is open with at least READ_CONTROL. On success the
        // descriptor is LocalAlloc'd and freed by LocalFreeGuard. Owner and
        // DACL pointers address memory inside that descriptor.
        let code = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _descriptor = LocalFreeGuard(descriptor);
        let owner_sid = sid_to_string(owner)?;
        if dacl.is_null() {
            return Ok(SecurityInfo {
                owner: owner_sid,
                aces: None,
            });
        }
        // SAFETY: a non-null DACL from GetSecurityInfo points at an ACL header
        // inside the descriptor, which is still allocated.
        let count = unsafe { (*dacl).AceCount };
        let mut aces = Vec::with_capacity(usize::from(count));
        for index in 0..count {
            let mut pace: *mut std::ffi::c_void = ptr::null_mut();
            // SAFETY: `index` is below AceCount and the descriptor is alive.
            let ok = unsafe { GetAce(dacl, u32::from(index), &mut pace) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            if pace.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ACE pointer is null",
                ));
            }
            // SAFETY: GetAce wrote a pointer to an ACE in the ACL. The header
            // is the first field of every ACE. SidStart of ACCESS_ALLOWED_ACE
            // is the SID for the three ACE types parsed below; those layouts
            // share that offset (asserted above).
            let header = unsafe { &*pace.cast::<ACE_HEADER>() };
            let ace_type = header.AceType;
            let flags = header.AceFlags;
            let mut mask = 0u32;
            let mut sid = String::new();
            if ace_type == super::ACCESS_ALLOWED_ACE_TYPE
                || ace_type == super::ACCESS_DENIED_ACE_TYPE
                || ace_type == super::ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            {
                let ace = unsafe { &*pace.cast::<ACCESS_ALLOWED_ACE>() };
                mask = ace.Mask;
                let sid_ptr = unsafe {
                    pace.cast::<u8>()
                        .add(offset_of!(ACCESS_ALLOWED_ACE, SidStart))
                        .cast()
                };
                sid = sid_to_string(sid_ptr)?;
            }
            aces.push(AceRecord {
                ace_type,
                flags,
                mask,
                sid,
            });
        }
        Ok(SecurityInfo {
            owner: owner_sid,
            aces: Some(aces),
        })
    }

    fn map_io(path: Option<&Path>, err: io::Error) -> SecureFileError {
        match path {
            Some(path) => path_io(path, err),
            None => SecureFileError::from(err),
        }
    }

    fn apply_private_acl(
        handle: HANDLE,
        directory: bool,
        path: Option<&Path>,
    ) -> Result<(), SecureFileError> {
        let info = read_security(handle).map_err(|err| map_io(path, err))?;
        let owners = owner_sids().map_err(SecureFileError::from)?;
        let trusted = trusted_sids().map_err(SecureFileError::from)?;
        match acl_problem(
            &info.owner,
            info.aces.as_deref(),
            directory,
            owners,
            trusted,
        ) {
            None => Ok(()),
            Some(PrivateProblem::Owner) => Err(eperm(path)),
            Some(PrivateProblem::Mode) => {
                write_private_dacl(handle, directory).map_err(|err| map_io(path, err))
            }
        }
    }

    fn write_private_dacl(handle: HANDLE, directory: bool) -> io::Result<()> {
        let sid = user_sid()?;
        let sid_len = sid.bytes.len;
        let mut size = mem::size_of::<ACL>() + mem::size_of::<ACCESS_ALLOWED_ACE>()
            - mem::size_of::<u32>()
            + sid_len;
        size = (size + 3) & !3;
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let acl: *mut ACL = buffer.as_mut_ptr().cast();
        // SAFETY: `buffer` holds at least `size` bytes. InitializeAcl writes the
        // ACL header. AddAccessAllowedAceEx copies the SID into that buffer.
        // SetSecurityInfo reads it before these locals are dropped.
        let ok = unsafe { InitializeAcl(acl, size as u32, ACL_REVISION) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let inherit = if directory {
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        } else {
            0
        };
        let ok = unsafe {
            AddAccessAllowedAceEx(
                acl,
                ACL_REVISION,
                inherit,
                FILE_ALL_ACCESS,
                sid.bytes.as_psid(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let code = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                acl,
                ptr::null_mut(),
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        Ok(())
    }

    enum Inspected<'a> {
        Link,
        Borrowed { file: &'a File, directory: bool },
        Owned { file: File, directory: bool },
    }

    fn inspect(target: SecureTarget<'_>) -> Result<Inspected<'_>, SecureFileError> {
        match target {
            SecureTarget::File(file) => {
                let (attrs, _tag) =
                    attributes_and_tag(file.as_raw_handle()).map_err(SecureFileError::from)?;
                Ok(Inspected::Borrowed {
                    file,
                    directory: attrs & super::FILE_ATTRIBUTE_DIRECTORY != 0,
                })
            }
            SecureTarget::Path(path) => {
                let opened = create_file(
                    path,
                    READ_CONTROL | FILE_READ_ATTRIBUTES,
                    SHARE_ALL,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL
                        | FILE_FLAG_OPEN_REPARSE_POINT
                        | FILE_FLAG_BACKUP_SEMANTICS,
                )
                .map_err(|err| path_io(path, err))?;
                let file = opened.into_file();
                let (attrs, tag) =
                    attributes_and_tag(file.as_raw_handle()).map_err(|err| path_io(path, err))?;
                if is_link_reparse_tag(tag) {
                    return Ok(Inspected::Link);
                }
                Ok(Inspected::Owned {
                    directory: attrs & super::FILE_ATTRIBUTE_DIRECTORY != 0,
                    file,
                })
            }
        }
    }

    fn inspected_parts(inspected: &Inspected<'_>) -> Option<(HANDLE, bool)> {
        match inspected {
            Inspected::Link => None,
            Inspected::Borrowed { file, directory } => Some((file.as_raw_handle(), *directory)),
            Inspected::Owned { file, directory } => Some((file.as_raw_handle(), *directory)),
        }
    }

    pub(super) fn private_problem(
        target: SecureTarget<'_>,
    ) -> Result<Option<PrivateProblem>, SecureFileError> {
        let inspected = inspect(target)?;
        let Some((handle, directory)) = inspected_parts(&inspected) else {
            return Ok(Some(PrivateProblem::Owner));
        };
        let info = read_security(handle).map_err(SecureFileError::from)?;
        let owners = owner_sids().map_err(SecureFileError::from)?;
        let trusted = trusted_sids().map_err(SecureFileError::from)?;
        Ok(acl_problem(
            &info.owner,
            info.aces.as_deref(),
            directory,
            owners,
            trusted,
        ))
    }

    pub(super) fn owned_by_current_user(target: SecureTarget<'_>) -> Result<bool, SecureFileError> {
        let inspected = inspect(target)?;
        let Some((handle, _directory)) = inspected_parts(&inspected) else {
            return Ok(false);
        };
        let info = read_security(handle).map_err(SecureFileError::from)?;
        let owners = owner_sids().map_err(SecureFileError::from)?;
        Ok(owners.iter().any(|sid| sid == &info.owner))
    }

    fn set_readonly(path: &Path, readonly: bool) -> io::Result<()> {
        let mut perms = std::fs::symlink_metadata(path)?.permissions();
        perms.set_readonly(readonly);
        std::fs::set_permissions(path, perms)
    }

    pub(super) fn make_private(path: &Path, mode: Option<u32>) -> Result<(), SecureFileError> {
        if let Some(mode) = mode
            && mode & 0o077 != 0
        {
            return set_readonly(path, mode & S_IWRITE == 0).map_err(|err| path_io(path, err));
        }
        let opened = create_file(
            path,
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            SHARE_ALL,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        )
        .map_err(|err| path_io(path, err))?;
        let file = opened.into_file();
        let (attrs, tag) =
            attributes_and_tag(file.as_raw_handle()).map_err(|err| path_io(path, err))?;
        if is_link_reparse_tag(tag) {
            return Err(eloop(path));
        }
        let directory = attrs & super::FILE_ATTRIBUTE_DIRECTORY != 0;
        apply_private_acl(file.as_raw_handle(), directory, Some(path))?;
        if let Some(mode) = mode
            && mode & S_IWRITE == 0
        {
            set_readonly(path, true).map_err(|err| path_io(path, err))?;
        }
        Ok(())
    }

    fn reopen(handle: HANDLE, access: u32, share: u32, flags: u32) -> io::Result<WinHandle> {
        // SAFETY: `handle` belongs to an open File the caller still holds.
        // ReOpenFile returns a new handle to the same file object.
        let reopened = unsafe { ReOpenFile(handle, access, share, flags) };
        if reopened.is_null() || reopened == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(WinHandle(reopened))
        }
    }

    pub(super) fn make_private_fd(file: &File, mode: u32) -> Result<(), SecureFileError> {
        if mode & 0o077 != 0 {
            return Err(SecureFileError::ModeNotPrivate { mode });
        }
        let reopened = reopen(file.as_raw_handle(), READ_CONTROL | WRITE_DAC, SHARE_ALL, 0)
            .map_err(SecureFileError::from)?;
        apply_private_acl(reopened.0, false, None)
    }

    fn move_replace(src: &Path, dst: &Path) -> io::Result<()> {
        let src_w = wide_path(src)?;
        let dst_w = wide_path(dst)?;
        // SAFETY: both paths are NUL-terminated. MOVEFILE_REPLACE_EXISTING is
        // the flag os.replace passes to MoveFileExW.
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn replace_io(src: &Path, dst: &Path, err: io::Error) -> SecureFileError {
        SecureFileError::Io {
            message: format!("replace {} -> {}: {err}", src.display(), dst.display()),
            source: err,
        }
    }

    fn is_permission(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::PermissionDenied
            || matches!(
                err.raw_os_error(),
                Some(code) if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_SHARING_VIOLATION as i32
            )
    }

    fn is_transient(err: &SecureFileError) -> bool {
        matches!(
            err.raw_os_error(),
            Some(code) if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_SHARING_VIOLATION as i32
        )
    }

    fn replace_once(src: &Path, dst: &Path) -> Result<(), SecureFileError> {
        match move_replace(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) if is_permission(&err) => {
                let info = std::fs::symlink_metadata(dst).ok();
                let readonly = info.as_ref().is_some_and(|meta| {
                    !meta.is_dir()
                        && meta.file_attributes()
                            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY
                            != 0
                });
                if !readonly {
                    return Err(replace_io(src, dst, err));
                }
            }
            Err(err) => return Err(replace_io(src, dst, err)),
        }
        set_readonly(dst, false).map_err(|err| path_io(dst, err))?;
        match move_replace(src, dst) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = set_readonly(dst, true);
                Err(replace_io(src, dst, err))
            }
        }
    }

    pub(super) fn replace(src: &Path, dst: &Path) -> Result<(), SecureFileError> {
        const REPLACE_RETRY_DELAYS: [Duration; 8] = [
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(300),
            Duration::from_millis(300),
        ];
        for delay in REPLACE_RETRY_DELAYS {
            match replace_once(src, dst) {
                Ok(()) => return Ok(()),
                Err(err) if is_transient(&err) && std::fs::symlink_metadata(src).is_ok() => {
                    std::thread::sleep(delay);
                }
                Err(err) => return Err(err),
            }
        }
        replace_once(src, dst)
    }

    fn append_component(current: &mut PathBuf, part: &OsStr) {
        // `PathBuf::push` treats `.` and `..` as navigation and deletes them
        // even when the prefix is verbatim. The `\\?\` namespace does not.
        let mut joined = current.as_os_str().to_os_string();
        let needs_sep = joined
            .as_encoded_bytes()
            .last()
            .is_some_and(|byte| *byte != b'\\' && *byte != b'/');
        if needs_sep {
            joined.push(r"\");
        }
        joined.push(part);
        *current = PathBuf::from(joined);
    }

    fn pin_stages(path: &Path) -> Vec<PathBuf> {
        // `pin_directory` passes the result of `std::path::absolute`. An
        // ordinary path no longer contains `.` or `..`. A `\\?\` path is
        // returned unchanged, and `components` still reports those names as
        // `CurDir` and `ParentDir`. Append them so each opened handle is a
        // prefix of the path `child` and `open` use.
        let mut stages = Vec::new();
        let mut current = PathBuf::new();
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => current.push(prefix.as_os_str()),
                Component::RootDir => {
                    current.push(component);
                    stages.push(current.clone());
                }
                Component::Normal(part) => {
                    append_component(&mut current, part);
                    stages.push(current.clone());
                }
                Component::CurDir | Component::ParentDir => {
                    append_component(&mut current, component.as_os_str());
                    stages.push(current.clone());
                }
            }
        }
        stages
    }

    /// Sharing mode of every pinned handle. Leaving out `FILE_SHARE_DELETE` is
    /// what stops a rename or delete of any component.
    const PIN_SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

    pub(super) fn pin_directory(path: &Path) -> Result<PinnedDirectory, SecureFileError> {
        pin_chain(path, PIN_SHARE, PIN_SHARE, false)
    }

    pub(super) fn pin_workspace_directory(path: &Path) -> Result<PinnedWorkspace, SecureFileError> {
        let pinned = pin_chain(path, PIN_SHARE, PIN_SHARE, true)?;
        let leaf = pinned.fd()?;
        if super::is_network_location_by_handle(leaf)? {
            let source = io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing remote or UNC network location as a pinned workspace",
            );
            return Err(super::with_path(
                pinned.path(),
                source,
                "refusing remote or UNC network location as a pinned workspace",
            ));
        }
        let frozen_id = file_id_info(leaf).map_err(|err| path_io(pinned.path(), err))?;
        let final_verbatim =
            final_path_by_handle(leaf).map_err(|err| path_io(pinned.path(), err))?;
        let ordinary_path = super::ordinary_path_from_verbatim(&final_verbatim)?;
        verify_pinned_leaf_with_policy(&pinned, &frozen_id, true)?;
        Ok(PinnedWorkspace {
            pinned: pinned.into(),
            ordinary_path,
            frozen_id,
        })
    }

    /// Test-only pin whose leaf handle also shares delete, so a test can
    /// rename, delete, or replace the leaf while the parents stay pinned. This
    /// is how a lost leaf lock is simulated; production code has no way to
    /// build it.
    #[cfg(test)]
    pub(super) fn pin_directory_with_unlocked_leaf(
        path: &Path,
    ) -> Result<PinnedDirectory, SecureFileError> {
        pin_chain(path, PIN_SHARE | FILE_SHARE_DELETE, PIN_SHARE, false)
    }

    /// Test-only pin that holds the chain of `opened` but reports `reported`
    /// as its path, without locking any name. It stands for the state after
    /// a parent lock was lost: a parent was renamed and something else took
    /// its name, while the held handles still name the original objects.
    /// NTFS refuses to rename a directory with open handles below it, so a
    /// test cannot reach that state by renaming. Both paths must have the
    /// same number of levels.
    #[cfg(test)]
    pub(super) fn pin_directory_reporting(
        opened: &Path,
        reported: &Path,
    ) -> Result<PinnedDirectory, SecureFileError> {
        let share = PIN_SHARE | FILE_SHARE_DELETE;
        let mut pinned = pin_chain(opened, share, share, false)?;
        let reported = std::path::absolute(reported).map_err(|err| path_io(reported, err))?;
        assert_eq!(pin_stages(&reported).len(), pinned.files.len());
        pinned.path = reported;
        Ok(pinned)
    }

    fn pin_chain(
        path: &Path,
        leaf_share: u32,
        ancestor_share: u32,
        strict_workspace: bool,
    ) -> Result<PinnedDirectory, SecureFileError> {
        let absolute = std::path::absolute(path).map_err(|err| path_io(path, err))?;
        let stages = pin_stages(&absolute);
        if stages.is_empty() {
            return Err(SecureFileError::from(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot pin a path with no directory",
            )));
        }
        let mut pinned = PinnedDirectory {
            path: absolute,
            files: Vec::with_capacity(stages.len()),
        };
        let leaf_index = stages.len() - 1;
        for (index, stage) in stages.into_iter().enumerate() {
            let is_leaf = index == leaf_index;
            let share = if is_leaf { leaf_share } else { ancestor_share };
            let opened = create_file(
                &stage,
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                share,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            )
            .map_err(|err| path_io(&stage, err))?;
            let file = opened.into_file();
            if strict_workspace {
                let info = handle_boundary_info(file.as_raw_handle())
                    .map_err(|err| path_io(&stage, err))?;
                if let Some(violation) = classify_windows_directory_boundary(info, is_leaf) {
                    pinned.files.push(file);
                    return Err(boundary_violation_error(Some(&stage), violation));
                }
                if info.file_attributes & super::FILE_ATTRIBUTE_DIRECTORY == 0 {
                    pinned.files.push(file);
                    return Err(enotdir(&stage));
                }
            } else {
                let (attrs, tag) =
                    attributes_and_tag(file.as_raw_handle()).map_err(|err| path_io(&stage, err))?;
                // Legacy `pin_directory` refuses symlinks and mount points
                // while `pin_workspace_directory` enforces the wider
                // name-surrogate, link-count, and sensitive-attribute policy.
                if is_link_reparse_tag(tag) {
                    pinned.files.push(file);
                    return Err(eloop(&stage));
                }
                if attrs & super::FILE_ATTRIBUTE_DIRECTORY == 0 {
                    pinned.files.push(file);
                    return Err(enotdir(&stage));
                }
            }
            pinned.files.push(file);
        }
        Ok(pinned)
    }

    pub(super) fn file_id_info(file: &File) -> io::Result<WindowsFileId> {
        let mut info = FILE_ID_INFO::default();
        // SAFETY: `file` keeps the handle open for the call. `info` is a
        // writable FILE_ID_INFO and the size passed is its exact size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(WindowsFileId {
            volume_serial: info.VolumeSerialNumber,
            file_id: info.FileId.Identifier,
        })
    }

    /// Upper bound on the buffer, in UTF-16 units. A Win32 path is at most
    /// 32,767 units; anything larger is treated as a failure.
    const MAX_FINAL_PATH_UNITS: u32 = 65_536;

    pub(super) fn final_path_by_handle(file: &File) -> io::Result<PathBuf> {
        let mut capacity: u32 = 512;
        loop {
            let mut buffer = vec![0u16; capacity as usize];
            // SAFETY: `file` keeps the handle open. `buffer` holds exactly
            // `capacity` writable units, the length passed. The call writes at
            // most that many units, NUL included.
            let written = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    capacity,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            };
            if written == 0 {
                return Err(io::Error::last_os_error());
            }
            if written < capacity {
                // Success: `written` excludes the terminating NUL.
                buffer.truncate(written as usize);
                return Ok(PathBuf::from(OsString::from_wide(&buffer)));
            }
            // Too small: `written` is the size needed, NUL included. It is
            // always larger than `capacity`; `max` keeps the loop growing.
            let needed = written.max(capacity.saturating_add(1));
            if needed > MAX_FINAL_PATH_UNITS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "final path name is longer than any Win32 path",
                ));
            }
            capacity = needed;
        }
    }

    pub(super) fn volume_fs_name(file: &File) -> io::Result<String> {
        let mut name = [0u16; MAX_PATH as usize + 1];
        // SAFETY: `file` keeps the handle open. The volume-name buffer and
        // every scalar out-pointer are null, which the API accepts. `name`
        // holds `name.len()` writable units, the length passed.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(name.len());
        String::from_utf16(&name[..len]).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file-system name is not Unicode",
            )
        })
    }

    /// The I/O manager checks the output alignment of this information class
    /// against 8 bytes and fails a 4-byte-aligned buffer with
    /// `ERROR_NOACCESS`, although the struct itself only needs 4.
    #[repr(C, align(8))]
    #[derive(Default)]
    struct AlignedRemoteProtocolInfo(FILE_REMOTE_PROTOCOL_INFO);

    pub(super) fn is_remote(file: &File) -> io::Result<bool> {
        let mut info = AlignedRemoteProtocolInfo::default();
        // SAFETY: `file` keeps the handle open. `info.0` is a writable,
        // 8-byte-aligned FILE_REMOTE_PROTOCOL_INFO and the size passed is the
        // struct's exact size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileRemoteProtocolInfo,
                (&mut info.0 as *mut FILE_REMOTE_PROTOCOL_INFO).cast(),
                mem::size_of::<FILE_REMOTE_PROTOCOL_INFO>() as u32,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        // A local file system has no remote-protocol information and rejects
        // the class. Every other failure is reported, not read as "local".
        match err.raw_os_error() {
            Some(code)
                if code == ERROR_INVALID_PARAMETER as i32
                    || code == ERROR_NOT_SUPPORTED as i32
                    || code == ERROR_INVALID_FUNCTION as i32 =>
            {
                Ok(false)
            }
            _ => Err(err),
        }
    }

    fn identity_changed(path: &Path) -> SecureFileError {
        let source = io::Error::new(
            io::ErrorKind::InvalidData,
            "pinned directory identity changed",
        );
        super::with_path(path, source, "pinned directory identity changed")
    }

    pub(super) fn verify_pinned_leaf_with_policy(
        pinned: &PinnedDirectory,
        expected: &WindowsFileId,
        strict_leaf_attributes: bool,
    ) -> Result<(), SecureFileError> {
        let path = pinned.path();
        let held_leaf = file_id_info(pinned.fd()?).map_err(|err| path_io(path, err))?;
        if held_leaf != *expected {
            return Err(identity_changed(path));
        }
        // `pin_chain` opened exactly these stages, in this order.
        let stages = pin_stages(path);
        if stages.len() != pinned.files.len() {
            return Err(identity_changed(path));
        }
        let leaf_index = stages.len().saturating_sub(1);
        // Root first: by the time a level is opened by its full path, every
        // level above it has just been found to be the held, non-link
        // directory. `FILE_FLAG_OPEN_REPARSE_POINT` only applies to the last
        // component of each open, which is the level being checked.
        for (index, (stage, held)) in stages.iter().zip(&pinned.files).enumerate() {
            let is_leaf = index == leaf_index;
            let held_id = file_id_info(held).map_err(|err| path_io(stage, err))?;
            // Attribute-only access with full sharing never conflicts with
            // the pinned handles and never takes a lock of its own.
            let reopened = create_file(
                stage,
                FILE_READ_ATTRIBUTES,
                SHARE_ALL,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            )
            .map_err(|err| path_io(stage, err))?
            .into_file();
            let info = handle_boundary_info(reopened.as_raw_handle())
                .map_err(|err| path_io(stage, err))?;
            if let Some(violation) =
                classify_windows_directory_boundary(info, strict_leaf_attributes && is_leaf)
            {
                return Err(boundary_violation_error(Some(stage), violation));
            }
            if info.file_attributes & super::FILE_ATTRIBUTE_DIRECTORY == 0 {
                return Err(enotdir(stage));
            }
            let found = file_id_info(&reopened).map_err(|err| path_io(stage, err))?;
            if found != held_id {
                return Err(identity_changed(stage));
            }
        }
        // The last stage is the leaf: its reopened identity equals the held
        // leaf identity, which equals `expected`.
        Ok(())
    }

    /// `nFileIndexHigh:nFileIndexLow` from `GetFileInformationByHandle`, the
    /// older 64-bit file index. Tests compare it with the FileIdInfo layout.
    #[cfg(test)]
    pub(super) fn legacy_file_index(file: &File) -> io::Result<u64> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `file` keeps the handle open and `info` is writable.
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow))
    }

    #[cfg(test)]
    mod pin_stage_tests {
        use std::path::Path;

        use super::pin_stages;

        fn texts(path: &str) -> Vec<String> {
            pin_stages(Path::new(path))
                .iter()
                .map(|stage| stage.to_string_lossy().into_owned())
                .collect()
        }

        #[test]
        fn verbatim_dot_and_dotdot_are_literal_prefixes() {
            assert_eq!(
                texts(r"\\?\C:\foo\..\bar"),
                [
                    r"\\?\C:\",
                    r"\\?\C:\foo",
                    r"\\?\C:\foo\..",
                    r"\\?\C:\foo\..\bar",
                ]
            );
            assert_eq!(
                texts(r"\\?\C:\foo\.\bar"),
                [
                    r"\\?\C:\",
                    r"\\?\C:\foo",
                    r"\\?\C:\foo\.",
                    r"\\?\C:\foo\.\bar",
                ]
            );
            assert_eq!(
                texts(r"\\?\UNC\server\share\dir\..\child"),
                [
                    r"\\?\UNC\server\share\",
                    r"\\?\UNC\server\share\dir",
                    r"\\?\UNC\server\share\dir\..",
                    r"\\?\UNC\server\share\dir\..\child",
                ]
            );
        }

        #[test]
        fn ordinary_path_stages_are_cumulative_prefixes() {
            assert_eq!(texts(r"C:\foo\bar"), [r"C:\", r"C:\foo", r"C:\foo\bar"]);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::Path;

    use super::*;

    fn assert_kind(err: &SecureFileError, kind: std::io::ErrorKind) {
        assert_eq!(err.io_kind(), Some(kind), "{err}");
    }

    fn symlink_file(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("symlink");
            true
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }

    #[test]
    fn private_modes_are_owner_only() {
        assert_eq!(IS_WINDOWS, cfg!(windows));
        assert_eq!(PRIVATE_FILE_MODE, 0o600);
        assert_eq!(PRIVATE_DIR_MODE, 0o700);
        assert_eq!(PRIVATE_FILE_MODE & 0o077, 0);
        assert_eq!(PRIVATE_DIR_MODE & 0o077, 0);
    }

    #[test]
    fn make_private_clears_private_problem_on_a_normal_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, b"x").unwrap();
        make_private(&path, None).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
        assert!(owned_by_current_user(SecureTarget::Path(&path), None, false).unwrap());
    }

    #[test]
    fn open_nofollow_round_trip_is_binary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let mut file =
            open_nofollow(&path, OpenFlags::RDWR | OpenFlags::CREAT, PRIVATE_FILE_MODE).unwrap();
        file.write_all(b"a\nb\r\n\x1a tail").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"a\nb\r\n\x1a tail");
        #[cfg(unix)]
        {
            let flags = rustix::io::fcntl_getfd(&file).unwrap();
            assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        }
        #[cfg(windows)]
        assert!(!win::handle_is_inheritable(&file).unwrap());
    }

    #[test]
    fn open_nofollow_refuses_a_symlink_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"keep").unwrap();
        let link = dir.path().join("link");
        if !symlink_file(&target, &link) {
            return;
        }
        for flags in [
            OpenFlags::RDONLY,
            OpenFlags::RDWR | OpenFlags::CREAT,
            OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::TRUNC,
            OpenFlags::WRONLY | OpenFlags::APPEND | OpenFlags::CREAT,
        ] {
            let err = open_nofollow(&link, flags, PRIVATE_FILE_MODE).unwrap_err();
            assert_kind(&err, filesystem_loop_kind());
            #[cfg(unix)]
            assert_eq!(
                err.raw_os_error(),
                Some(rustix::io::Errno::LOOP.raw_os_error())
            );
        }
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(fs::read(&link).unwrap(), b"keep");
    }

    #[test]
    fn open_nofollow_refuses_a_dangling_symlink_without_creating() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let link = dir.path().join("link");
        if !symlink_file(&missing, &link) {
            return;
        }
        let err = open_nofollow(&link, OpenFlags::RDWR | OpenFlags::CREAT, PRIVATE_FILE_MODE)
            .unwrap_err();
        assert_kind(&err, filesystem_loop_kind());
        assert!(!missing.exists());
    }

    #[test]
    fn open_nofollow_excl_trunc_and_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let file = open_nofollow(
            &path,
            OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL,
            PRIVATE_FILE_MODE,
        )
        .unwrap();
        drop(file);
        let err = open_nofollow(
            &path,
            OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL,
            PRIVATE_FILE_MODE,
        )
        .unwrap_err();
        assert_kind(&err, std::io::ErrorKind::AlreadyExists);

        let mut file = open_nofollow(&path, OpenFlags::WRONLY | OpenFlags::APPEND, 0).unwrap();
        file.write_all(b"1").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"2").unwrap();
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"12");

        let _ = open_nofollow(&path, OpenFlags::WRONLY | OpenFlags::TRUNC, 0).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"");

        let err = open_nofollow(dir.path().join("absent"), OpenFlags::RDONLY, 0).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::NotFound);
    }

    #[test]
    fn make_private_fd_then_private_problem_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        let file =
            open_nofollow(&path, OpenFlags::RDWR | OpenFlags::CREAT, PRIVATE_FILE_MODE).unwrap();
        make_private_fd(&file, PRIVATE_FILE_MODE).unwrap();
        assert_eq!(
            private_problem(SecureTarget::File(&file), None, false).unwrap(),
            None
        );
        assert!(owned_by_current_user(SecureTarget::File(&file), None, false).unwrap());
        drop(file);
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );
    }

    #[test]
    fn fsync_directory_on_a_directory_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("entry"), b"x").unwrap();
        fsync_directory(dir.path()).unwrap();
    }

    #[test]
    fn replace_overwrites_a_file_and_keeps_the_source_when_the_target_is_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        replace(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());

        let src = dir.path().join("src2");
        fs::write(&src, b"new").unwrap();
        let dst_dir = dir.path().join("dir");
        fs::create_dir(&dst_dir).unwrap();
        assert!(replace(&src, &dst_dir).is_err());
        assert_eq!(fs::read(&src).unwrap(), b"new");
    }

    #[test]
    fn windows_link_tags_and_dacl_rules() {
        const S_IFREG: u32 = 0o100000;
        const S_IFDIR: u32 = 0o040000;
        let reparse = FILE_ATTRIBUTE_REPARSE_POINT;
        let cloud = 0x9000_601Au32;
        assert!(classify_windows_link(
            S_IFLNK,
            reparse,
            IO_REPARSE_TAG_SYMLINK
        ));
        assert!(classify_windows_link(
            S_IFDIR,
            reparse,
            IO_REPARSE_TAG_MOUNT_POINT
        ));
        assert!(!classify_windows_link(S_IFREG, reparse, cloud));
        assert!(!classify_windows_link(S_IFREG, 0x20, 0));
        assert!(classify_windows_link(
            S_IFREG,
            reparse,
            IO_REPARSE_TAG_SYMLINK
        ));
        assert!(classify_windows_link(
            S_IFREG,
            reparse,
            IO_REPARSE_TAG_MOUNT_POINT
        ));
        assert!(!classify_windows_link(S_IFDIR, 0, 0));
        assert!(!classify_windows_link(S_IFREG, reparse, 0));
        assert!(!is_link_reparse_tag(0));
        assert!(!is_link_reparse_tag(cloud));

        let user = "S-1-5-21-1-2-3-1001";
        let foreign = "S-1-5-21-9-9-9-1002";
        let everyone = "S-1-1-0";
        let owners = vec![user.to_owned(), SID_ADMINISTRATORS.to_owned()];
        let mut trusted = owners.clone();
        trusted.push(SID_SYSTEM.to_owned());
        trusted.push(SID_OWNER_RIGHTS.to_owned());
        let allow = |sid: &str| AceRecord {
            ace_type: ACCESS_ALLOWED_ACE_TYPE,
            flags: 0,
            mask: 0x001F_01FF,
            sid: sid.to_owned(),
        };
        let problem = |owner: &str, aces: Option<&[AceRecord]>, directory: bool| {
            acl_problem(owner, aces, directory, &owners, &trusted)
        };

        assert_eq!(problem(user, Some(&[]), false), None);
        assert_eq!(problem(user, None, false), Some(PrivateProblem::Mode));
        assert_eq!(
            problem(foreign, Some(&[allow(user)]), false),
            Some(PrivateProblem::Owner)
        );
        assert_eq!(problem("", Some(&[]), false), Some(PrivateProblem::Owner));
        assert_eq!(problem(user, Some(&[allow(user)]), false), None);
        assert_eq!(problem(user, Some(&[allow(SID_SYSTEM)]), false), None);
        assert_eq!(
            problem(user, Some(&[allow(SID_ADMINISTRATORS)]), false),
            None
        );
        assert_eq!(problem(user, Some(&[allow(SID_OWNER_RIGHTS)]), false), None);
        assert_eq!(
            problem(user, Some(&[allow(everyone)]), false),
            Some(PrivateProblem::Mode)
        );
        assert_eq!(
            problem(user, Some(&[allow("S-1-5-32-545")]), false),
            Some(PrivateProblem::Mode)
        );
        let mut zero = allow(everyone);
        zero.mask = 0;
        assert_eq!(problem(user, Some(&[zero]), false), None);
        let mut inherit = allow(everyone);
        inherit.flags = INHERIT_ONLY_ACE;
        assert_eq!(problem(user, Some(&[inherit.clone()]), false), None);
        assert_eq!(
            problem(user, Some(&[inherit]), true),
            Some(PrivateProblem::Mode)
        );
        let deny = AceRecord {
            ace_type: ACCESS_DENIED_ACE_TYPE,
            flags: 0,
            mask: 0x001F_01FF,
            sid: everyone.to_owned(),
        };
        assert_eq!(problem(user, Some(&[deny, allow(user)]), false), None);
        let audit = AceRecord {
            ace_type: 0x2,
            flags: 0,
            mask: 0,
            sid: String::new(),
        };
        assert_eq!(problem(user, Some(&[audit, allow(user)]), false), None);
        let object_allow = AceRecord {
            ace_type: 0x5,
            flags: 0,
            mask: 1,
            sid: user.to_owned(),
        };
        assert_eq!(
            problem(user, Some(&[object_allow]), false),
            Some(PrivateProblem::Mode)
        );
        let callback = AceRecord {
            ace_type: ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            flags: 0,
            mask: 1,
            sid: everyone.to_owned(),
        };
        assert_eq!(
            problem(user, Some(&[callback]), false),
            Some(PrivateProblem::Mode)
        );
        let callback_user = AceRecord {
            ace_type: ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            flags: 0,
            mask: 1,
            sid: user.to_owned(),
        };
        assert_eq!(problem(user, Some(&[callback_user]), false), None);
        assert!(is_deny_ace(0x1) && is_deny_ace(0x6) && is_deny_ace(0xA) && is_deny_ace(0xC));
        assert!(is_sacl_ace(0x2) && is_sacl_ace(0x14));
        assert!(!is_sacl_ace(0x15));
        assert!(!is_deny_ace(0x0));
    }

    #[cfg(unix)]
    #[test]
    fn posix_is_link_stat_ignores_reparse_tags() {
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
        let symlink_mode = rustix::fs::FileType::Symlink.as_raw_mode() as u32;
        assert_eq!(symlink_mode, S_IFLNK);
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
        let regular = 0o100000u32 as rustix::fs::RawMode;
        assert_ne!(
            rustix::fs::FileType::from_raw_mode(regular),
            rustix::fs::FileType::Symlink
        );
        let cloud_like = LinkStat {
            mode: 0o100000,
            file_attributes: FILE_ATTRIBUTE_REPARSE_POINT,
            reparse_tag: IO_REPARSE_TAG_SYMLINK,
        };
        assert!(!is_link_stat(cloud_like));
        assert!(classify_windows_link(
            cloud_like.mode,
            cloud_like.file_attributes,
            cloud_like.reparse_tag
        ));
        assert!(is_link_stat(LinkStat {
            mode: S_IFLNK,
            file_attributes: 0,
            reparse_tag: 0,
        }));
    }

    #[cfg(unix)]
    fn permission_bits(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn posix_chmod_and_fchmod_match_the_mode_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        fs::write(&path, b"x").unwrap();
        set_mode(&path, 0o644);
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        make_private(&path, Some(0o600)).unwrap();
        assert_eq!(permission_bits(&path), 0o600);
        assert_eq!(
            private_problem(SecureTarget::Path(&path), None, false).unwrap(),
            None
        );

        set_mode(&path, 0o640);
        let file = std::fs::File::open(&path).unwrap();
        assert_eq!(
            private_problem(SecureTarget::File(&file), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert!(owned_by_current_user(SecureTarget::File(&file), None, false).unwrap());
        make_private_fd(&file, 0o600).unwrap();
        let mode = file.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            private_problem(SecureTarget::File(&file), None, false).unwrap(),
            None
        );
        make_private_fd(&file, 0o640).unwrap();
        assert_eq!(
            private_problem(SecureTarget::File(&file), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
    }

    #[cfg(unix)]
    #[test]
    fn posix_directory_default_is_0700_and_snapshot_skips_stat() {
        let dir = tempfile::tempdir().unwrap();
        let private_dir = dir.path().join("private");
        fs::create_dir(&private_dir).unwrap();
        set_mode(&private_dir, 0o755);
        assert_eq!(
            private_problem(SecureTarget::Path(&private_dir), None, false).unwrap(),
            Some(PrivateProblem::Mode)
        );
        make_private(&private_dir, None).unwrap();
        assert_eq!(permission_bits(&private_dir), 0o700);
        assert_eq!(
            private_problem(SecureTarget::Path(&private_dir), None, false).unwrap(),
            None
        );

        let me = current_user_id(false);
        assert_eq!(me, rustix::process::getuid().as_raw());
        assert_eq!(current_user_id(true), rustix::process::geteuid().as_raw());
        let missing = Path::new("/no/such/securefile-snapshot");
        assert_eq!(
            private_problem(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me.wrapping_add(1),
                    mode: 0o600,
                }),
                false,
            )
            .unwrap(),
            Some(PrivateProblem::Owner)
        );
        assert_eq!(
            private_problem(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me,
                    mode: 0o644
                }),
                false,
            )
            .unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert_eq!(
            private_problem(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me,
                    mode: 0o100600,
                }),
                false,
            )
            .unwrap(),
            None
        );
        assert_eq!(
            private_problem(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me,
                    mode: 0o100640,
                }),
                false,
            )
            .unwrap(),
            Some(PrivateProblem::Mode)
        );
        assert_eq!(
            private_problem(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me,
                    mode: 0o4700
                }),
                false,
            )
            .unwrap(),
            None
        );
        assert!(
            !owned_by_current_user(
                SecureTarget::Path(missing),
                Some(StatSnapshot {
                    uid: me.wrapping_add(1),
                    mode: 0o600,
                }),
                false,
            )
            .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn posix_open_and_fsync_follow_only_where_the_original_call_does() {
        let dir = tempfile::tempdir().unwrap();
        let file = open_nofollow(dir.path(), OpenFlags::RDONLY, 0).unwrap();
        assert!(file.metadata().unwrap().is_dir());

        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("linkdir");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        fsync_directory(&link).unwrap();

        let regular = dir.path().join("file");
        fs::write(&regular, b"x").unwrap();
        let err = fsync_directory(&regular).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::NotADirectory);
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::NOTDIR.raw_os_error())
        );

        set_mode(&regular, 0o644);
        let via = dir.path().join("via");
        std::os::unix::fs::symlink(&regular, &via).unwrap();
        make_private(&via, None).unwrap();
        assert_eq!(permission_bits(&regular), 0o600);
        assert_eq!(
            private_problem(SecureTarget::Path(&via), None, false).unwrap(),
            None
        );
        let err = open_nofollow(&via, OpenFlags::RDONLY, 0).unwrap_err();
        assert_kind(&err, filesystem_loop_kind());

        let info = rustix::fs::lstat(&via).unwrap();
        assert!(is_link_stat(LinkStat {
            mode: info.st_mode as u32,
            file_attributes: 0,
            reparse_tag: 0,
        }));
        let info = rustix::fs::lstat(&regular).unwrap();
        assert!(!is_link_stat(LinkStat {
            mode: info.st_mode as u32,
            file_attributes: 0,
            reparse_tag: 0,
        }));
    }

    #[cfg(unix)]
    #[test]
    fn posix_replace_overwrites_a_read_only_file_and_pin_is_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        set_mode(&dst, 0o444);
        replace(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());

        let err = pin_directory(dir.path()).unwrap_err();
        assert!(matches!(err, SecureFileError::PinDirectoryUnsupported));
        assert_eq!(
            err.to_string(),
            "pin_directory is the Windows stand-in for O_DIRECTORY/dir_fd walks; POSIX callers use dir_fd directly"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_open_flags_match_the_crt() {
        assert_eq!(OpenFlags::WRONLY.bits(), 1);
        assert_eq!(OpenFlags::RDWR.bits(), 2);
        assert_eq!(OpenFlags::APPEND.bits(), 8);
        assert_eq!(OpenFlags::CREAT.bits(), 0x100);
        assert_eq!(OpenFlags::TRUNC.bits(), 0x200);
        assert_eq!(OpenFlags::EXCL.bits(), 0x400);
    }

    #[cfg(windows)]
    #[test]
    fn windows_directory_open_is_rejected_and_snapshot_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let err = open_nofollow(dir.path(), OpenFlags::RDONLY, 0).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::IsADirectory);

        let path = dir.path().join("secret");
        fs::write(&path, b"x").unwrap();
        make_private(&path, Some(PRIVATE_FILE_MODE)).unwrap();
        let fake = StatSnapshot {
            uid: 0,
            mode: 0o777,
        };
        assert_eq!(
            private_problem(SecureTarget::Path(&path), Some(fake), true).unwrap(),
            None
        );
        let sid = current_user_id(false).unwrap();
        assert!(sid.starts_with("S-1-5-"));
        assert_eq!(current_user_id(true).unwrap(), sid);
    }

    #[cfg(windows)]
    #[test]
    fn windows_make_private_fd_rejects_a_wide_mode_and_directory_children_inherit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let file = open_nofollow(
            &path,
            OpenFlags::WRONLY | OpenFlags::CREAT,
            PRIVATE_FILE_MODE,
        )
        .unwrap();
        let err = make_private_fd(&file, 0o644).unwrap_err();
        assert!(matches!(
            err,
            SecureFileError::ModeNotPrivate { mode: 0o644 }
        ));
        drop(file);

        let private_dir = dir.path().join("private");
        fs::create_dir(&private_dir).unwrap();
        make_private(&private_dir, Some(PRIVATE_DIR_MODE)).unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&private_dir), None, false).unwrap(),
            None
        );
        let child = private_dir.join("child");
        fs::write(&child, b"x").unwrap();
        assert_eq!(
            private_problem(SecureTarget::Path(&child), None, false).unwrap(),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_replace_overwrites_a_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        let mut perms = fs::metadata(&dst).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&dst, perms).unwrap();
        replace(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_symlink_is_not_private_and_make_private_refuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        if !symlink_file(&target, &link) {
            return;
        }
        assert_eq!(
            private_problem(SecureTarget::Path(&link), None, false).unwrap(),
            Some(PrivateProblem::Owner)
        );
        assert!(!owned_by_current_user(SecureTarget::Path(&link), None, false).unwrap());
        let err = make_private(&link, Some(PRIVATE_FILE_MODE)).unwrap_err();
        assert_kind(&err, filesystem_loop_kind());
    }

    #[cfg(windows)]
    #[test]
    fn windows_pin_directory_opens_children_and_rejects_a_bad_component() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        {
            let pinned = pin_directory(&nested).unwrap();
            let created = pinned
                .open(
                    "new",
                    OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL,
                    PRIVATE_FILE_MODE,
                )
                .unwrap();
            drop(created);
            replace(pinned.child("new").unwrap(), pinned.child("final").unwrap()).unwrap();
            assert!(pinned.child("..").is_err());
            assert!(pinned.child(".").is_err());
            assert!(pinned.child("x:y").is_err());
            assert!(pinned.child(r"x\y").is_err());
            assert!(pinned.child("").is_err());
            assert!(pinned.fd().is_ok());
            assert!(pinned.stat().unwrap().is_dir());
            assert!(fs::rename(&nested, dir.path().join("a").join("moved")).is_err());
            assert!(fs::rename(dir.path().join("a"), dir.path().join("moved")).is_err());
        }
        fs::rename(&nested, dir.path().join("a").join("moved")).unwrap();
        assert!(dir.path().join("a").join("moved").join("final").is_file());

        let plain = dir.path().join("plain");
        fs::write(&plain, b"x").unwrap();
        let err = pin_directory(&plain).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::NotADirectory);

        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("linkdir");
        if std::os::windows::fs::symlink_dir(&real, &link).is_ok() {
            let err = pin_directory(&link).unwrap_err();
            assert_kind(&err, filesystem_loop_kind());
        }
    }

    /// The name-surrogate test is the documented bit 29, not a list of tags:
    /// every link-like tag (including ones `is_link_reparse_tag` does not
    /// name) is true, and placeholder/storage tags are false.
    #[test]
    fn name_surrogate_bit_covers_links_and_skips_placeholders() {
        const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
        const IO_REPARSE_TAG_GLOBAL_REPARSE: u32 = 0xA000_0019;
        const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
        const IO_REPARSE_TAG_CLOUD_6: u32 = 0x9000_601A;
        const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;
        const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
        const IO_REPARSE_TAG_APPEXECLINK: u32 = 0x8000_001B;
        for tag in [
            IO_REPARSE_TAG_SYMLINK,
            IO_REPARSE_TAG_MOUNT_POINT,
            IO_REPARSE_TAG_LX_SYMLINK,
            IO_REPARSE_TAG_GLOBAL_REPARSE,
        ] {
            assert!(is_name_surrogate_reparse_tag(tag), "{tag:#x}");
        }
        for tag in [
            0,
            IO_REPARSE_TAG_CLOUD,
            IO_REPARSE_TAG_CLOUD_6,
            IO_REPARSE_TAG_ONEDRIVE,
            IO_REPARSE_TAG_DEDUP,
            IO_REPARSE_TAG_APPEXECLINK,
        ] {
            assert!(!is_name_surrogate_reparse_tag(tag), "{tag:#x}");
        }
        // The two checks differ: the existing link test misses these.
        assert!(!is_link_reparse_tag(IO_REPARSE_TAG_LX_SYMLINK));
        assert!(!is_link_reparse_tag(IO_REPARSE_TAG_GLOBAL_REPARSE));
    }

    /// The 64-bit pair keeps the low half little-endian and refuses, rather
    /// than truncates, an ID whose high half is in use.
    #[test]
    fn file_id_pair_keeps_the_low_half_and_refuses_a_wide_id() {
        let mut file_id = [0u8; 16];
        file_id[..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        let narrow = WindowsFileId {
            volume_serial: 0xDEAD_BEEF,
            file_id,
        };
        assert_eq!(
            narrow.identity_pair().unwrap(),
            (0xDEAD_BEEF, 0x0102_0304_0506_0708)
        );
        for high_byte in 8..16 {
            let mut wide = narrow;
            wide.file_id[high_byte] = 1;
            let err = wide.identity_pair().unwrap_err();
            assert_kind(&err, std::io::ErrorKind::Unsupported);
        }
    }

    /// Only NTFS earns the full pinning guarantee; every other answer is a
    /// "best effort" warning grade, never a refusal.
    #[test]
    fn filesystem_full_pin_table() {
        for name in ["NTFS", "ntfs", "Ntfs"] {
            assert!(filesystem_gives_full_pin(name), "{name}");
        }
        for name in ["ReFS", "FAT32", "FAT", "exFAT", "CSVFS", "", "NTFS "] {
            assert!(!filesystem_gives_full_pin(name), "{name:?}");
        }
    }

    /// A remote protocol answers "network location" without asking for the
    /// final path, so a final-path failure cannot turn a known remote
    /// location into an error. A local handle still needs the final path, and
    /// its failure is reported.
    #[test]
    fn network_location_skips_the_final_path_when_remote() {
        let denied = || -> Result<PathBuf, &'static str> { Err("final path denied") };
        assert_eq!(network_location_lazily(|| Ok(true), denied), Ok(true));
        assert_eq!(
            network_location_lazily(|| Ok(false), denied),
            Err("final path denied")
        );
        assert_eq!(
            network_location_lazily(|| Err("remote query failed"), denied),
            Err("remote query failed")
        );
        let unc = || Ok::<_, &'static str>(PathBuf::from(r"\\?\UNC\server\share\dir"));
        assert_eq!(network_location_lazily(|| Ok(false), unc), Ok(true));
        let local = || Ok::<_, &'static str>(PathBuf::from(r"\\?\C:\dir"));
        assert_eq!(network_location_lazily(|| Ok(false), local), Ok(false));
    }

    /// Names a verbatim path may hold but an ordinary path would trim,
    /// reinterpret, or redirect. Platform-neutral: it works on UTF-16 units.
    #[test]
    fn verbatim_name_problem_table() {
        let check = |name: &str| verbatim_name_problem(&name.encode_utf16().collect::<Vec<_>>());
        for ok in [
            "dir",
            "a.b",
            "server",
            "share$",
            ".hidden",
            "name with space",
            "目录",
        ] {
            assert_eq!(check(ok), None, "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "name.",
            "name ",
            "dir. ",
            "?",
            "a?b",
            "a*b",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a/b",
            "a\\b",
            "a\u{1}b",
            "share:stream",
            "C:",
            "CON",
            "nul.txt",
            "COM1",
            "LPT\u{b9}",
            "conin$",
        ] {
            assert!(check(bad).is_some(), "{bad:?}");
        }
        // Unpaired UTF-16 surrogates would silently drift to U+FFFD under lossy
        // conversion and must always be rejected.
        for lone_surrogate in [
            &[0x0078u16, 0xD800][..],
            &[0x0078u16, 0xDC00][..],
            &[0xD800u16][..],
        ] {
            assert!(
                verbatim_name_problem(lone_surrogate).is_some(),
                "{lone_surrogate:x?}"
            );
        }
    }

    /// UNC paths in both spellings are network locations; drive, device, and
    /// volume-GUID paths are not, unless the handle reported a remote protocol.
    #[test]
    fn unc_paths_and_remote_handles_are_network_locations() {
        for unc in [
            r"\\?\UNC\server\share\dir",
            r"\\?\unc\server\share",
            r"\\server\share\dir",
            "//server/share",
        ] {
            assert!(is_unc_path(Path::new(unc)), "{unc}");
            assert!(is_network_location(Path::new(unc), false), "{unc}");
        }
        for local in [
            r"\\?\C:\dir",
            r"C:\dir",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\dir",
            r"\\?\UNC",
            r"\\",
            r"\dir",
            "",
        ] {
            assert!(!is_unc_path(Path::new(local)), "{local}");
            assert!(!is_network_location(Path::new(local), false), "{local}");
        }
        assert!(is_network_location(Path::new(r"\\?\Z:\dir"), true));
    }

    /// DOS device names are recognised with any case, extension, or trailing
    /// space; look-alikes are not.
    #[test]
    fn reserved_dos_name_table() {
        for name in [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "nul.txt",
            "CON .txt",
            "COM1",
            "com9",
            "COM0",
            "LPT1",
            "lpt9.log",
            "COM\u{b9}",
            "LPT\u{b3}",
            "CONIN$",
            "conout$",
        ] {
            assert!(is_reserved_dos_name(name), "{name}");
        }
        for name in [
            "CONSOLE", "COM10", "LPT", "COM", "NULL", "xCON", "repo", "", ".CON", "COM1x",
        ] {
            assert!(!is_reserved_dos_name(name), "{name}");
        }
    }

    #[cfg(windows)]
    fn open_dir_following(path: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
    }

    /// `mklink /J` with argv-separated paths, the helper other crates use.
    /// The console window is suppressed.
    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J failed for {}: {}",
            link.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The same directory opened twice has one identity; a different
    /// directory, or a directory deleted and recreated under the same name,
    /// has another.
    #[cfg(windows)]
    #[test]
    fn windows_file_id_is_stable_per_object_and_changes_on_recreate() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let a = file_id_info(&open_dir_following(&first)).unwrap();
        let b = file_id_info(&open_dir_following(&first)).unwrap();
        assert_eq!(a, b);
        let other = file_id_info(&open_dir_following(&second)).unwrap();
        assert_ne!(a.file_id, other.file_id);
        assert_eq!(a.volume_serial, other.volume_serial);

        fs::remove_dir(&first).unwrap();
        fs::create_dir(&first).unwrap();
        let recreated = file_id_info(&open_dir_following(&first)).unwrap();
        assert_ne!(a, recreated);
    }

    /// On NTFS the low half of the 128-bit ID is the older 64-bit file index
    /// and the high half is zero, so the byte order in `identity_pair` is
    /// right. Skipped on other file systems.
    #[cfg(windows)]
    #[test]
    fn windows_file_id_low_half_is_the_ntfs_file_index() {
        let dir = tempfile::tempdir().unwrap();
        let file = open_dir_following(dir.path());
        let fs_name = volume_fs_name(&file).unwrap();
        if !filesystem_gives_full_pin(&fs_name) {
            eprintln!("skipped: temp volume is {fs_name}, not NTFS");
            return;
        }
        let id = file_id_info(&file).unwrap();
        let (_serial, low) = id.identity_pair().unwrap();
        assert_eq!(low, win::legacy_file_index(&file).unwrap());
    }

    /// A handle opened through a junction reports the target's real path, the
    /// same path a handle opened on the target reports.
    #[cfg(windows)]
    #[test]
    fn windows_final_path_resolves_a_junction_to_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        create_junction(&link, &real);
        let via_link = final_path_by_handle(&open_dir_following(&link)).unwrap();
        let direct = final_path_by_handle(&open_dir_following(&real)).unwrap();
        assert_eq!(via_link, direct);
        assert!(via_link.as_os_str().to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(via_link.file_name().unwrap(), "real");
        let ordinary = ordinary_path_from_verbatim(&via_link).unwrap();
        assert_eq!(ordinary.file_name().unwrap(), "real");
    }

    /// The final path uses the on-disk case and the long name, whatever
    /// spelling opened the handle. The short-name half is skipped when the
    /// volume does not generate 8.3 names.
    #[cfg(windows)]
    #[test]
    fn windows_final_path_normalizes_case_and_short_names() {
        let dir = tempfile::tempdir().unwrap();
        let mixed = dir.path().join("MixedCase");
        fs::create_dir(&mixed).unwrap();
        let expected = final_path_by_handle(&open_dir_following(&mixed)).unwrap();
        assert_eq!(expected.file_name().unwrap(), "MixedCase");
        let upper = final_path_by_handle(&open_dir_following(&dir.path().join("MIXEDCASE")));
        assert_eq!(upper.unwrap(), expected);

        let long = dir.path().join("long directory name");
        fs::create_dir(&long).unwrap();
        let short = dir.path().join("LONGDI~1");
        if !short.is_dir() {
            eprintln!("skipped: no 8.3 short name was generated on the temp volume");
            return;
        }
        let via_short = final_path_by_handle(&open_dir_following(&short)).unwrap();
        assert_eq!(via_short.file_name().unwrap(), "long directory name");
        assert_eq!(
            via_short,
            final_path_by_handle(&open_dir_following(&long)).unwrap()
        );
    }

    /// The verbatim prefix is removed only when the ordinary form round-trips
    /// through `std::path::absolute` and names no device or stream. These are
    /// string checks; nothing is opened.
    #[cfg(windows)]
    #[test]
    fn windows_ordinary_path_from_verbatim_table() {
        let long_tail = ["a".repeat(100), "b".repeat(100), "c".repeat(100)].join(r"\");
        let long_verbatim = format!(r"\\?\C:\{long_tail}");
        let long_ordinary = format!(r"C:\{long_tail}");
        let ok: [(&str, &str); 8] = [
            (r"\\?\C:\Users\dev\repo", r"C:\Users\dev\repo"),
            (r"\\?\C:\", r"C:\"),
            (r"\\?\d:\work", r"d:\work"),
            (r"\\?\C:\a.b\.hidden\c d", r"C:\a.b\.hidden\c d"),
            (r"\\?\UNC\server\share\dir", r"\\server\share\dir"),
            (r"\\?\unc\server\share$\dir", r"\\server\share$\dir"),
            (r"\\?\UNC\server\share\", r"\\server\share\"),
            (&long_verbatim, &long_ordinary),
        ];
        for (input, want) in ok {
            let got = ordinary_path_from_verbatim(Path::new(input)).unwrap();
            assert_eq!(got.as_os_str(), want, "{input}");
        }
        for bad in [
            r"\\?\C:\dir\CON",
            r"\\?\C:\dir\nul.txt",
            r"\\?\C:\COM1\dir",
            r"\\?\C:\dir\name.",
            r"\\?\C:\dir\name ",
            r"\\?\C:\dir\..\x",
            r"\\?\C:\dir\.\x",
            r"\\?\C:\dir\file:stream",
            r"\\?\C:",
            r"\\?\C:dir",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\dir",
            r"\\.\C:\dir",
            r"C:\plain",
            r"\\server\share",
        ] {
            let err = ordinary_path_from_verbatim(Path::new(bad)).unwrap_err();
            assert_kind(&err, std::io::ErrorKind::InvalidInput);
        }
    }

    /// Inputs that an earlier version let through because it only checked
    /// `Component::Normal` names and relied on the `std::path::absolute`
    /// round trip. Every one must be refused with `InvalidInput`; the
    /// assertion lists all that were not.
    #[cfg(windows)]
    #[test]
    fn windows_ordinary_path_from_verbatim_refuses_prefix_and_trailing_bypasses() {
        let refused = [
            // A `\\?\UNC\` tail that forms another verbatim or device prefix.
            r"\\?\UNC\?\GLOBALROOT\Device\HarddiskVolume1\work",
            r"\\?\UNC\?\Volume{00000000-0000-0000-0000-000000000000}\dir",
            r"\\?\UNC\.\PhysicalDrive0",
            r"\\?\UNC\.\C:\dir",
            r"\\?\UNC\?\C:\dir\..\x",
            r"\\?\UNC\?\C:\dir\name.",
            // Server and share must be present and well formed.
            r"\\?\UNC\server\share:stream\dir",
            r"\\?\UNC\server",
            r"\\?\UNC\server\",
            r"\\?\UNC\server\share",
            r"\\?\UNC\\share\dir",
            r"\\?\UNC\server\\dir",
            r"\\?\UNC\server.\share\dir",
            r"\\?\UNC\server \share\dir",
            r"\\?\UNC\server\share.\dir",
            r"\\?\UNC\server\share \dir",
            r"\\?\UNC\CON\share\dir",
            r"\\?\UNC\server\NUL\dir",
            r"\\?\UNC\server\share\dir.\sub",
            // Trailing dot or space before a separator, or before a final one.
            r"\\?\C:\dir.\sub",
            r"\\?\C:\dir \sub",
            r"\\?\C:\dir\name.\",
            r"\\?\C:\dir\name \",
            // Empty, separator-like, or wildcard components.
            r"\\?\C:\dir\\sub",
            r"\\?\C:\dir\a/b",
            r"\\?\C:\dir\a?b",
            r"\\?\C:\dir\a*b",
        ];
        let accepted: Vec<String> = refused
            .iter()
            .filter_map(
                |input| match ordinary_path_from_verbatim(Path::new(input)) {
                    Ok(got) => Some(format!("{input} -> Ok({})", got.display())),
                    Err(err) if err.io_kind() != Some(std::io::ErrorKind::InvalidInput) => {
                        Some(format!("{input} -> wrong error kind: {err}"))
                    }
                    Err(_) => None,
                },
            )
            .collect();
        assert!(accepted.is_empty(), "not refused:\n{}", accepted.join("\n"));
    }

    /// The temp volume reports a file-system name, and a local directory is
    /// neither remote nor a network location.
    #[cfg(windows)]
    #[test]
    fn windows_temp_volume_has_a_name_and_is_local() {
        let dir = tempfile::tempdir().unwrap();
        let file = open_dir_following(dir.path());
        let name = volume_fs_name(&file).unwrap();
        assert!(!name.is_empty());
        assert!(!is_remote(&file).unwrap());
        assert!(!is_network_location_by_handle(&file).unwrap());
    }

    /// An intact pin passes the recheck, and a wrong frozen identity fails it
    /// even though nothing on disk changed.
    #[cfg(windows)]
    #[test]
    fn windows_verify_leaf_passes_intact_and_fails_on_a_wrong_identity() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("work");
        fs::create_dir(&leaf).unwrap();
        let pinned = pin_directory(&leaf).unwrap();
        let frozen = file_id_info(pinned.fd().unwrap()).unwrap();
        pinned.verify_leaf(&frozen).unwrap();

        let mut wrong = frozen;
        wrong.file_id[0] ^= 1;
        let err = pinned.verify_leaf(&wrong).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::InvalidData);
        let mut other_volume = frozen;
        other_volume.volume_serial ^= 1;
        assert!(pinned.verify_leaf(&other_volume).is_err());
    }

    /// With the leaf lock removed (test-only constructor), the leaf can be
    /// renamed away and a new directory created under its name. The held
    /// handle still has the frozen identity, so only the reopen-and-compare
    /// step can notice, and it must.
    #[cfg(windows)]
    #[test]
    fn windows_verify_leaf_fails_when_the_leaf_is_recreated() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("work");
        fs::create_dir(&leaf).unwrap();
        let pinned = win::pin_directory_with_unlocked_leaf(&leaf).unwrap();
        let frozen = file_id_info(pinned.fd().unwrap()).unwrap();
        pinned.verify_leaf(&frozen).unwrap();

        fs::rename(&leaf, dir.path().join("moved")).unwrap();
        fs::create_dir(&leaf).unwrap();
        assert_eq!(file_id_info(pinned.fd().unwrap()).unwrap(), frozen);
        let err = pinned.verify_leaf(&frozen).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::InvalidData);
    }

    /// With the leaf lock removed, the leaf is moved and a junction to the
    /// original object takes its name. Following the junction would find the
    /// frozen identity; the recheck must open the junction itself and refuse.
    #[cfg(windows)]
    #[test]
    fn windows_verify_leaf_fails_when_the_leaf_becomes_a_junction() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("work");
        fs::create_dir(&leaf).unwrap();
        let pinned = win::pin_directory_with_unlocked_leaf(&leaf).unwrap();
        let frozen = file_id_info(pinned.fd().unwrap()).unwrap();

        let moved = dir.path().join("moved");
        fs::rename(&leaf, &moved).unwrap();
        create_junction(&leaf, &moved);
        assert_eq!(
            file_id_info(&open_dir_following(&leaf)).unwrap(),
            frozen,
            "following the junction reaches the original object"
        );
        let err = pinned.verify_leaf(&frozen).unwrap_err();
        assert_kind(&err, filesystem_loop_kind());
    }

    /// A parent was moved to `moved_parent` and a junction to it took the
    /// name `parent`; the held handles still name the original parent and
    /// leaf (test-only pin). Following the junction reaches the frozen leaf,
    /// so reopening only the full path finds nothing wrong. The recheck must
    /// open every level without following it and refuse at the junction.
    #[cfg(windows)]
    #[test]
    fn windows_verify_leaf_fails_when_a_parent_becomes_a_junction() {
        let dir = tempfile::tempdir().unwrap();
        let moved = dir.path().join("moved_parent");
        let original_leaf = moved.join("work");
        fs::create_dir_all(&original_leaf).unwrap();
        let parent = dir.path().join("parent");
        create_junction(&parent, &moved);
        let leaf = parent.join("work");

        let pinned = win::pin_directory_reporting(&original_leaf, &leaf).unwrap();
        let frozen = file_id_info(pinned.fd().unwrap()).unwrap();
        assert_eq!(
            file_id_info(&open_dir_following(&leaf)).unwrap(),
            frozen,
            "following the parent junction reaches the original leaf"
        );
        let err = pinned.verify_leaf(&frozen).unwrap_err();
        assert_kind(&err, filesystem_loop_kind());
    }

    /// The same chain with no junction passes, so the refusal above comes
    /// from the junction and not from the test-only constructor.
    #[cfg(windows)]
    #[test]
    fn windows_verify_leaf_passes_on_the_reporting_pin_when_paths_agree() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("parent").join("work");
        fs::create_dir_all(&leaf).unwrap();
        let pinned = win::pin_directory_reporting(&leaf, &leaf).unwrap();
        let frozen = file_id_info(pinned.fd().unwrap()).unwrap();
        pinned.verify_leaf(&frozen).unwrap();
    }

    /// The production pin keeps the leaf locked: the rename the leaf tests
    /// above rely on is refused, so they really needed the test-only pin.
    #[cfg(windows)]
    #[test]
    fn windows_production_pin_refuses_the_leaf_rename_the_simulation_needs() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("work");
        fs::create_dir(&leaf).unwrap();
        let pinned = pin_directory(&leaf).unwrap();
        assert!(fs::rename(&leaf, dir.path().join("moved")).is_err());
        drop(pinned);
    }

    #[test]
    fn windows_boundary_decision_tables_reject_hardlinks_reparse_and_sensitive_bits() {
        const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
        const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
        const DIR_ATTR: u32 = 0x0000_0010;
        const NORMAL_FILE_ATTR: u32 = 0x0000_0020;

        // Clean regular directory (both ancestor and leaf) and clean file pass.
        let clean_dir = WindowsHandleBoundaryInfo {
            file_attributes: DIR_ATTR,
            reparse_tag: 0,
            number_of_links: 1,
        };
        assert_eq!(classify_windows_directory_boundary(clean_dir, false), None);
        assert_eq!(classify_windows_directory_boundary(clean_dir, true), None);

        let clean_file = WindowsHandleBoundaryInfo {
            file_attributes: NORMAL_FILE_ATTR,
            reparse_tag: 0,
            number_of_links: 1,
        };
        assert_eq!(classify_windows_file_boundary(clean_file), None);

        // Hardlink (`nNumberOfLinks > 1`) is always refused for both files and directories.
        let hardlinked_file = WindowsHandleBoundaryInfo {
            number_of_links: 2,
            ..clean_file
        };
        assert_eq!(
            classify_windows_file_boundary(hardlinked_file),
            Some(WindowsBoundaryViolation::HardLink { links: 2 })
        );
        let hardlinked_dir = WindowsHandleBoundaryInfo {
            number_of_links: 3,
            ..clean_dir
        };
        assert_eq!(
            classify_windows_directory_boundary(hardlinked_dir, false),
            Some(WindowsBoundaryViolation::HardLink { links: 3 })
        );

        // Name-surrogate and untagged reparse points are refused on directories.
        for (attrs, tag) in [
            (
                DIR_ATTR | FILE_ATTRIBUTE_REPARSE_POINT,
                IO_REPARSE_TAG_SYMLINK,
            ),
            (
                DIR_ATTR | FILE_ATTRIBUTE_REPARSE_POINT,
                IO_REPARSE_TAG_MOUNT_POINT,
            ),
            (
                DIR_ATTR | FILE_ATTRIBUTE_REPARSE_POINT,
                IO_REPARSE_TAG_LX_SYMLINK,
            ),
            (DIR_ATTR | FILE_ATTRIBUTE_REPARSE_POINT, 0),
        ] {
            let info = WindowsHandleBoundaryInfo {
                file_attributes: attrs,
                reparse_tag: tag,
                number_of_links: 1,
            };
            assert_eq!(
                classify_windows_directory_boundary(info, false),
                Some(WindowsBoundaryViolation::ReparsePoint { tag }),
                "attrs={attrs:#x} tag={tag:#x}"
            );
        }

        // Non-surrogate cloud placeholder stays allowed on directories,
        // but strict regular-file boundaries reject every reparse point.
        let cloud_dir = WindowsHandleBoundaryInfo {
            file_attributes: DIR_ATTR | FILE_ATTRIBUTE_REPARSE_POINT,
            reparse_tag: IO_REPARSE_TAG_CLOUD,
            number_of_links: 1,
        };
        assert_eq!(classify_windows_directory_boundary(cloud_dir, true), None);
        let cloud_file = WindowsHandleBoundaryInfo {
            file_attributes: NORMAL_FILE_ATTR | FILE_ATTRIBUTE_REPARSE_POINT,
            reparse_tag: IO_REPARSE_TAG_CLOUD,
            number_of_links: 1,
        };
        assert_eq!(
            classify_windows_file_boundary(cloud_file),
            Some(WindowsBoundaryViolation::ReparsePoint {
                tag: IO_REPARSE_TAG_CLOUD
            })
        );

        // HIDDEN and SYSTEM are allowed on ancestor OS dirs (C:\, AppData)
        // but rejected on the leaf workspace and on regular files.
        let hidden_system_dir = WindowsHandleBoundaryInfo {
            file_attributes: DIR_ATTR | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            reparse_tag: 0,
            number_of_links: 1,
        };
        assert_eq!(
            classify_windows_directory_boundary(hidden_system_dir, false),
            None
        );
        assert_eq!(
            classify_windows_directory_boundary(hidden_system_dir, true),
            Some(WindowsBoundaryViolation::SensitiveAttributes {
                attributes: FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
            })
        );

        // FILE_ATTRIBUTE_DEVICE is always rejected at any level.
        let device_dir = WindowsHandleBoundaryInfo {
            file_attributes: DIR_ATTR | FILE_ATTRIBUTE_DEVICE,
            reparse_tag: 0,
            number_of_links: 1,
        };
        assert_eq!(
            classify_windows_directory_boundary(device_dir, false),
            Some(WindowsBoundaryViolation::SensitiveAttributes {
                attributes: FILE_ATTRIBUTE_DEVICE
            })
        );

        let hidden_file = WindowsHandleBoundaryInfo {
            file_attributes: NORMAL_FILE_ATTR | FILE_ATTRIBUTE_HIDDEN,
            reparse_tag: 0,
            number_of_links: 1,
        };
        assert_eq!(
            classify_windows_file_boundary(hidden_file),
            Some(WindowsBoundaryViolation::SensitiveAttributes {
                attributes: FILE_ATTRIBUTE_HIDDEN
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_workdir_identity_rechecks_the_held_workspace() {
        let root = tempfile::tempdir().unwrap();
        let mut pin = pin_workspace_directory(root.path()).unwrap();
        pin.frozen_id.volume_serial ^= 1;
        let err = crate::WorkdirIdentity::try_from(&pin).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::InvalidData);
    }

    #[cfg(windows)]
    #[test]
    fn windows_pin_workspace_and_regular_file_boundary_enforce_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        fs::create_dir(&workspace).unwrap();

        // A clean local directory pins, returns an ordinary C:\... path,
        // passes verify(), and prevents renaming while pinned.
        {
            let pinned = pin_workspace_directory(&workspace).unwrap();
            assert!(
                !pinned
                    .ordinary_path()
                    .to_string_lossy()
                    .starts_with(r"\\?\")
            );
            assert_eq!(pinned.ordinary_path().file_name().unwrap(), "workspace");
            pinned.verify().unwrap();
            assert!(fs::rename(&workspace, dir.path().join("moved-ws")).is_err());
        }

        // A junction leaf or junction parent is refused.
        let junction_leaf = dir.path().join("junc-leaf");
        create_junction(&junction_leaf, &workspace);
        let err = pin_workspace_directory(&junction_leaf).unwrap_err();
        let _ = fs::remove_dir(&junction_leaf);
        assert_kind(&err, filesystem_loop_kind());

        // A hidden leaf workspace is refused.
        let hidden_dir = dir.path().join("hidden-ws");
        fs::create_dir(&hidden_dir).unwrap();
        assert!(
            std::process::Command::new("attrib")
                .arg("+H")
                .arg(&hidden_dir)
                .status()
                .unwrap()
                .success()
        );
        let err = pin_workspace_directory(&hidden_dir).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::PermissionDenied);

        // A regular file is refused as a workspace.
        let regular = dir.path().join("plain.txt");
        fs::write(&regular, b"hello").unwrap();
        let err = pin_workspace_directory(&regular).unwrap_err();
        assert_kind(&err, std::io::ErrorKind::NotADirectory);

        // `verify_regular_file_boundary` accepts a clean file, rejects a
        // hardlinked file (`nNumberOfLinks > 1`), and rejects a hidden file.
        {
            let file = open_nofollow(&regular, OpenFlags::RDONLY, 0).unwrap();
            verify_regular_file_boundary(&file, Some(&regular)).unwrap();
        }
        let hardlink = dir.path().join("hardlink.txt");
        fs::hard_link(&regular, &hardlink).unwrap();
        {
            let file = open_nofollow(&hardlink, OpenFlags::RDONLY, 0).unwrap();
            let err = verify_regular_file_boundary(&file, Some(&hardlink)).unwrap_err();
            assert_kind(&err, std::io::ErrorKind::PermissionDenied);
            assert!(
                err.to_string().contains("nNumberOfLinks=2"),
                "unexpected error: {err}"
            );
        }
        fs::remove_file(&hardlink).unwrap();
        assert!(
            std::process::Command::new("attrib")
                .arg("+H")
                .arg(&regular)
                .status()
                .unwrap()
                .success()
        );
        {
            let file = open_nofollow(&regular, OpenFlags::RDONLY, 0).unwrap();
            let err = verify_regular_file_boundary(&file, Some(&regular)).unwrap_err();
            assert_kind(&err, std::io::ErrorKind::PermissionDenied);
        }
    }
}
