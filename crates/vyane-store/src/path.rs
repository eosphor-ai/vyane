use std::path::{Component, Path, PathBuf};
#[cfg(any(unix, windows))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::{Result, StoreError};

/// Length of the SQLite database file header.
pub const SQLITE_HEADER_LEN: usize = 100;
/// Magic string at the start of every SQLite 3 database file.
pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

#[cfg(any(unix, windows))]
const DATABASE_CREATE_ATTEMPTS: usize = 128;
#[cfg(any(unix, windows))]
pub const DATABASE_CREATE_PREFIX: &str = ".vyane-task-db-create";
#[cfg(any(unix, windows))]
static DATABASE_CREATE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
pub const WINDOWS_ERROR_ACCESS_DENIED: i32 = 5;
#[cfg(windows)]
pub const WINDOWS_ERROR_SHARING_VIOLATION: i32 = 32;
#[cfg(windows)]
const WINDOWS_TRANSIENT_RETRY_DELAYS: [Duration; 7] = [
    Duration::from_millis(2),
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(20),
    Duration::from_millis(40),
    Duration::from_millis(80),
    Duration::from_millis(120),
];

/// Fields read from the main-file SQLite header without opening SQLite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseHeader {
    /// `PRAGMA user_version`, header bytes 60..64.
    pub user_version: u32,
    /// `PRAGMA application_id`, header bytes 68..72.
    pub application_id: i64,
}

/// Return the path to a SQLite sidecar such as `-wal` or `-shm`.
#[must_use]
pub fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

/// Normalize a database path into a stable per-file registry/lock key without
/// creating directories or files on disk.
///
/// Canonicalizes the deepest existing ancestor and replays any not-yet-created
/// trailing components, so `open` (before parent or file creation) and later
/// opens share one key. `.` and `..` collapse, including `..` through a missing
/// directory. On Windows, `std::path::absolute` plus a non-verbatim trailing
/// dot/space trim match Win32 and SQLite; verbatim paths keep those characters
/// because they name a different file. On Windows and macOS the key is then
/// case-folded. Linux keeps the exact spelling.
pub fn canonical_db_key(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() || path.file_name().is_none() || ends_with_path_separator(path) {
        return Err(StoreError::InvalidInput(
            "database path must include a file name".into(),
        ));
    }
    #[cfg(windows)]
    let verbatim = is_windows_verbatim(path);
    #[cfg(windows)]
    if !verbatim && let Some(raw_name) = path.file_name() {
        let _ = trim_windows_component(raw_name)?;
    }
    let absolute = std::path::absolute(path)?;
    if absolute.file_name().is_none() || ends_with_path_separator(&absolute) {
        return Err(StoreError::InvalidInput(
            "database path must include a file name".into(),
        ));
    }
    let mut cursor = absolute.as_path();
    let mut tail = Vec::new();
    let canonical_base = loop {
        match std::fs::canonicalize(cursor) {
            Ok(canonical) => break canonical,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let Some(parent) = cursor.parent() else {
                    return Err(error.into());
                };
                let component = cursor
                    .components()
                    .next_back()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
                if matches!(component, Component::RootDir | Component::Prefix(_)) {
                    return Err(error.into());
                }
                tail.push(component);
                cursor = parent;
            }
            Err(error) => return Err(error.into()),
        }
    };
    let mut resolved = canonical_base;
    for component in tail.into_iter().rev() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                #[cfg(windows)]
                if !verbatim {
                    resolved.push(trim_windows_component(name)?);
                    continue;
                }
                resolved.push(name);
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    if resolved.file_name().is_none() {
        return Err(StoreError::InvalidInput(
            "database path must include a file name".into(),
        ));
    }
    Ok(fold_lock_key_case(resolved))
}

#[cfg(windows)]
pub fn is_windows_verbatim(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix)) if prefix.kind().is_verbatim()
    )
}

#[cfg(windows)]
fn trim_windows_component(name: &std::ffi::OsStr) -> Result<std::ffi::OsString> {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    let mut units: Vec<u16> = name.encode_wide().collect();
    while matches!(units.last().copied(), Some(0x0020 | 0x002E)) {
        units.pop();
    }
    if units.is_empty() {
        return Err(StoreError::InvalidInput(
            "database path must include a file name".into(),
        ));
    }
    Ok(std::ffi::OsString::from_wide(&units))
}

#[cfg(windows)]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};

    if let Some(utf8) = path.to_str() {
        return PathBuf::from(utf8.to_uppercase().to_lowercase());
    }
    let mut folded = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if let Some(ch) = char::from_u32(u32::from(unit)) {
            let mut buf = [0_u16; 2];
            for upper in ch.to_uppercase() {
                for lower in upper.to_lowercase() {
                    folded.extend_from_slice(lower.encode_utf16(&mut buf));
                }
            }
        } else {
            folded.push(unit);
        }
    }
    PathBuf::from(std::ffi::OsString::from_wide(&folded))
}

#[cfg(target_os = "macos")]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    if let Some(utf8) = path.to_str() {
        return PathBuf::from(utf8.to_uppercase().to_lowercase());
    }
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.make_ascii_uppercase();
    bytes.make_ascii_lowercase();
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn fold_lock_key_case(path: PathBuf) -> PathBuf {
    path
}

fn ends_with_path_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    {
        bytes.ends_with(b"\\") || bytes.ends_with(b"/")
    }
    #[cfg(not(windows))]
    {
        bytes.ends_with(b"/")
    }
}

/// `Ok(true)` when `path` is an existing regular file.
///
/// A missing path is `Ok(false)` and is not created. A symlink or any other
/// non-file fails closed.
pub fn regular_database_file_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StoreError::InvalidInput(
            "database path must not traverse a symlink".into(),
        )),
        Ok(metadata) if !metadata.is_file() => Err(StoreError::InvalidInput(
            "database files must be regular files".into(),
        )),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Open a validated database file with `READ_WRITE | NO_MUTEX | NOFOLLOW`.
pub fn open_database(path: &Path) -> Result<Connection> {
    validate_path_strict(path)?;
    open_database_unchecked(path)
}

/// Open a database file whose path, symlinks, and permissions were already
/// validated in the current critical section.
pub(crate) fn open_database_unchecked(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// Open an already-validated WAL database in read-only mode for the reader pool.
pub(crate) fn open_pooled_reader_unchecked(path: &Path) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// Validate symlink components, sidecar symlinks, and strict at-rest file
/// permissions without mutating or repairing any existing file.
pub fn validate_path_strict(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        reject_symlink_components(path)?;
        reject_existing_sidecar_symlinks(path)?;
        validate_database_files(path)?;
    }
    #[cfg(windows)]
    {
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let pinned = vyane_core::securefile::pin_directory(parent).map_err(map_securefile_error)?;
        drop(pinned);
        // `validate_database_files_strict` already rejects symlinks and
        // non-regular files on the main database and existing `-wal`/`-shm`
        // sidecars in one pass.
        validate_database_files_strict(path)?;
    }
    Ok(())
}

/// Open an existing database read-only without creating it or its parent
/// directory, validating the raw 100-byte SQLite header before SQLite opens it.
pub fn open_readonly_database(
    path: &Path,
    precheck: impl FnOnce(&DatabaseHeader) -> Result<()>,
) -> Result<Connection> {
    validate_path_strict(path)?;
    precheck(&read_database_header(path)?)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Ok(Connection::open_with_flags(path, flags)?)
}

/// Read and parse the 100-byte SQLite header of the main database file.
pub fn read_database_header(path: &Path) -> Result<DatabaseHeader> {
    use std::io::Read as _;

    let file = open_header_reader(path)?;
    let mut header = Vec::with_capacity(SQLITE_HEADER_LEN);
    file.take(SQLITE_HEADER_LEN as u64)
        .read_to_end(&mut header)?;
    parse_database_header(&header)
}

/// Parse a 100-byte SQLite 3 file header.
pub fn parse_database_header(header: &[u8]) -> Result<DatabaseHeader> {
    if header.len() < SQLITE_HEADER_LEN {
        return Err(StoreError::CorruptData(
            "database file is too short to be a SQLite database".into(),
        ));
    }
    if &header[..SQLITE_HEADER_MAGIC.len()] != SQLITE_HEADER_MAGIC {
        return Err(StoreError::CorruptData(
            "database file is not a SQLite database".into(),
        ));
    }
    let field = |offset: usize| {
        i32::from_be_bytes([
            header[offset],
            header[offset + 1],
            header[offset + 2],
            header[offset + 3],
        ])
    };
    let user_version = field(60);
    let user_version = u32::try_from(user_version).map_err(|_| {
        StoreError::CorruptData(format!(
            "invalid negative or oversized user_version {user_version}"
        ))
    })?;
    Ok(DatabaseHeader {
        user_version,
        application_id: i64::from(field(68)),
    })
}

fn header_symlink_error() -> StoreError {
    StoreError::InvalidInput("database path must not traverse a symlink".into())
}

fn header_not_file_error() -> StoreError {
    StoreError::InvalidInput("database files must be regular files".into())
}

fn regular_file_metadata(path: &Path) -> Result<std::fs::Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(header_symlink_error());
    }
    if !metadata.is_file() {
        return Err(header_not_file_error());
    }
    Ok(metadata)
}

#[cfg(unix)]
fn open_header_reader(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt as _;

    let before = regular_file_metadata(path)?;
    let file = std::fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(header_symlink_error());
    }
    Ok(file)
}

#[cfg(windows)]
fn open_header_reader(path: &Path) -> Result<std::fs::File> {
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

    regular_file_metadata(path)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let opened = file.metadata()?;
    if opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || opened.is_symlink() {
        return Err(header_symlink_error());
    }
    if !opened.is_file() {
        return Err(header_not_file_error());
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_header_reader(path: &Path) -> Result<std::fs::File> {
    regular_file_metadata(path)?;
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(header_not_file_error());
    }
    Ok(file)
}

#[cfg(not(windows))]
fn database_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn ensure_parent_directory(parent: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    reject_symlink_components(parent)?;
    if !parent.try_exists()? {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    validate_private_directory(parent)
}

#[cfg(unix)]
pub(crate) fn ensure_open_parent_directory(path: &Path) -> Result<()> {
    ensure_parent_directory(database_parent(path))
}

#[cfg(unix)]
pub(crate) fn validate_existing_parent(path: &Path) -> Result<()> {
    let parent = database_parent(path);
    let result = validate_private_directory(parent);
    if matches!(&result, Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound) {
        // A dangling symlink in an ancestor can also produce NotFound.
        reject_symlink_components(parent)?;
    }
    result
}

#[cfg(unix)]
pub fn prepare_database_path(path: &Path) -> Result<()> {
    let parent = database_parent(path);
    ensure_parent_directory(parent)?;
    reject_symlink_components(path)?;
    reject_existing_sidecar_symlinks(path)?;

    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let candidate = create_closed_database_candidate(parent)?;
            publish_database_candidate(&candidate, path)?;
        }
        Err(error) => return Err(error.into()),
    }
    validate_database_files(path)
}

#[cfg(unix)]
pub fn create_closed_database_candidate(parent: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    for _ in 0..DATABASE_CREATE_ATTEMPTS {
        let sequence = DATABASE_CREATE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            "{DATABASE_CREATE_PREFIX}-{}-{sequence}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                let configured = (|| -> std::io::Result<()> {
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
                    let metadata = file.metadata()?;
                    if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "new database candidate is not a private regular file",
                        ));
                    }
                    Ok(())
                })();
                drop(file);
                if let Err(error) = configured {
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error.into());
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not reserve a unique database candidate",
    )
    .into())
}

#[cfg(unix)]
pub fn publish_database_candidate(candidate: &Path, path: &Path) -> Result<()> {
    let published = std::fs::hard_link(candidate, path);
    let _ = std::fs::remove_file(candidate);
    match published {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_database_files(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
pub fn validate_database_files(path: &Path) -> Result<()> {
    validate_database_file(path, true)?;
    validate_database_file(&sqlite_sidecar(path, "-wal"), false)?;
    validate_database_file(&sqlite_sidecar(path, "-shm"), false)
}

#[cfg(unix)]
pub fn validate_database_files_strict(path: &Path) -> Result<()> {
    validate_database_files(path)
}

#[cfg(unix)]
fn validate_private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StoreError::InvalidInput(
            "database parent must be a real directory".into(),
        ));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(StoreError::InvalidInput(
            "database parent must not be group- or world-writable".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn reject_symlink_components(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(StoreError::InvalidInput(
                    "database path must not traverse a symlink".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn reject_existing_sidecar_symlinks(path: &Path) -> Result<()> {
    for candidate in [sqlite_sidecar(path, "-wal"), sqlite_sidecar(path, "-shm")] {
        match std::fs::symlink_metadata(candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(StoreError::InvalidInput(
                    "database sidecars must not be symlinks".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_database_file(path: &Path, required: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StoreError::InvalidInput(
            "database files must not be symlinks".into(),
        )),
        Ok(metadata) if !metadata.is_file() => Err(StoreError::InvalidInput(
            "database files must be regular files".into(),
        )),
        Ok(metadata) if metadata.permissions().mode() & 0o7777 != 0o600 => {
            Err(StoreError::InvalidInput(
                "database file permissions must be 0600; repair them while the store is offline"
                    .into(),
            ))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn map_securefile_error(error: vyane_core::securefile::SecureFileError) -> StoreError {
    match error {
        vyane_core::securefile::SecureFileError::Io { message, source } => {
            if message.contains("Too many levels of symbolic links")
                || matches!(
                    source.kind(),
                    std::io::ErrorKind::IsADirectory | std::io::ErrorKind::NotADirectory
                )
            {
                StoreError::InvalidInput(message)
            } else {
                StoreError::Io(source)
            }
        }
        other => StoreError::InvalidInput(other.to_string()),
    }
}

#[cfg(windows)]
pub fn is_transient_windows_io(error: &std::io::Error, allow_access_denied: bool) -> bool {
    match error.raw_os_error() {
        Some(WINDOWS_ERROR_SHARING_VIOLATION) => true,
        Some(WINDOWS_ERROR_ACCESS_DENIED) => allow_access_denied,
        _ => false,
    }
}

#[cfg(windows)]
fn is_transient_windows_securefile(
    error: &vyane_core::securefile::SecureFileError,
    allow_access_denied: bool,
) -> bool {
    match error {
        vyane_core::securefile::SecureFileError::Io { source, .. } => {
            is_transient_windows_io(source, allow_access_denied)
        }
        _ => false,
    }
}

#[cfg(windows)]
pub fn retry_windows_transient<T, E>(
    mut operation: impl FnMut() -> std::result::Result<T, E>,
    is_transient: impl Fn(&E) -> bool,
) -> std::result::Result<T, E> {
    for delay in WINDOWS_TRANSIENT_RETRY_DELAYS {
        match operation() {
            Ok(value) => return Ok(value),
            Err(error) if is_transient(&error) => std::thread::sleep(delay),
            Err(error) => return Err(error),
        }
    }
    operation()
}

#[cfg(windows)]
fn ensure_parent_directory(parent: &Path) -> Result<()> {
    let absolute_parent = std::path::absolute(parent)?;
    let mut existing = absolute_parent.clone();
    let mut missing = Vec::new();
    loop {
        match std::fs::symlink_metadata(&existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Err(error.into());
                };
                missing.push(name);
                if !existing.pop() {
                    return Err(error.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    let pinned = vyane_core::securefile::pin_directory(&existing).map_err(map_securefile_error)?;
    drop(pinned);
    if missing.is_empty() {
        return Ok(());
    }
    for name in missing.into_iter().rev() {
        existing.push(name);
        match std::fs::create_dir(&existing) {
            Ok(()) => {
                vyane_core::securefile::make_private(
                    &existing,
                    Some(vyane_core::securefile::PRIVATE_DIR_MODE),
                )
                .map_err(map_securefile_error)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    let pinned =
        vyane_core::securefile::pin_directory(&absolute_parent).map_err(map_securefile_error)?;
    drop(pinned);
    Ok(())
}

#[cfg(windows)]
pub fn prepare_database_path(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Fast path when the database file already exists: pin the parent directory
    // and check the file/sidecars in a single pass instead of pinning thrice.
    match retry_windows_transient(
        || std::fs::symlink_metadata(path),
        |error| is_transient_windows_io(error, false),
    ) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(StoreError::InvalidInput(
                "database path must not traverse a symlink".into(),
            ));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(StoreError::InvalidInput(
                "database files must be regular files".into(),
            ));
        }
        Ok(_) => {
            let pinned =
                vyane_core::securefile::pin_directory(parent).map_err(map_securefile_error)?;
            drop(pinned);
            return validate_database_files_strict(path);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    ensure_parent_directory(parent)?;
    reject_symlink_components(path)?;
    reject_existing_sidecar_symlinks(path)?;

    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let candidate = create_closed_database_candidate(parent)?;
            publish_database_candidate(&candidate, path)?;
        }
        Err(error) => return Err(error.into()),
    }
    validate_database_files_strict(path)
}

#[cfg(windows)]
fn create_closed_database_candidate(parent: &Path) -> Result<PathBuf> {
    use vyane_core::securefile::{
        OpenFlags as SecureOpenFlags, PRIVATE_FILE_MODE, SecureTarget, make_private_fd,
        open_nofollow, private_problem,
    };

    for _ in 0..DATABASE_CREATE_ATTEMPTS {
        let sequence = DATABASE_CREATE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(
            "{DATABASE_CREATE_PREFIX}-{}-{sequence}",
            std::process::id()
        ));
        match open_nofollow(
            &candidate,
            SecureOpenFlags::RDWR | SecureOpenFlags::CREAT | SecureOpenFlags::EXCL,
            PRIVATE_FILE_MODE,
        ) {
            Ok(file) => {
                let configured = (|| -> Result<()> {
                    make_private_fd(&file, PRIVATE_FILE_MODE).map_err(map_securefile_error)?;
                    if private_problem(SecureTarget::File(&file), None, false)
                        .map_err(map_securefile_error)?
                        .is_some()
                    {
                        return Err(StoreError::InvalidInput(
                            "new database candidate is not a private regular file".into(),
                        ));
                    }
                    Ok(())
                })();
                drop(file);
                if let Err(error) = configured {
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error);
                }
                return Ok(candidate);
            }
            Err(error) if error.io_kind() == Some(std::io::ErrorKind::AlreadyExists) => {}
            Err(error) => return Err(map_securefile_error(error)),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not reserve a unique database candidate",
    )
    .into())
}

#[cfg(windows)]
fn publish_database_candidate(candidate: &Path, path: &Path) -> Result<()> {
    let published = retry_windows_transient(
        || std::fs::hard_link(candidate, path),
        |error| is_transient_windows_io(error, true),
    );
    let _ = retry_windows_transient(
        || std::fs::remove_file(candidate),
        |error| is_transient_windows_io(error, true),
    );
    match published {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_database_files_strict(path)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn reject_symlink_components(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pinned = vyane_core::securefile::pin_directory(parent).map_err(map_securefile_error)?;
    drop(pinned);
    match retry_windows_transient(
        || std::fs::symlink_metadata(path),
        |error| is_transient_windows_io(error, false),
    ) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(StoreError::InvalidInput(
            "database path must not traverse a symlink".into(),
        )),
        Ok(metadata) if !metadata.is_file() => Err(StoreError::InvalidInput(
            "database files must be regular files".into(),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn reject_existing_sidecar_symlinks(path: &Path) -> Result<()> {
    for candidate in [sqlite_sidecar(path, "-wal"), sqlite_sidecar(path, "-shm")] {
        match retry_windows_transient(
            || std::fs::symlink_metadata(&candidate),
            |error| is_transient_windows_io(error, true),
        ) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(StoreError::InvalidInput(
                    "database sidecars must not be symlinks".into(),
                ));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(StoreError::InvalidInput(
                    "database files must be regular files".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SidecarModePolicy {
    Strict,
    AwaitInheritedTightening,
    TightenInherited,
}

#[cfg(windows)]
pub(crate) fn parent_has_non_private_mode(path: &Path) -> bool {
    use vyane_core::securefile::{PrivateProblem, SecureTarget, private_problem};

    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    matches!(
        retry_windows_transient(
            || private_problem(SecureTarget::Path(parent), None, false),
            |error| is_transient_windows_securefile(error, false),
        ),
        Ok(Some(PrivateProblem::Mode))
    )
}

#[cfg(windows)]
pub fn validate_database_files_strict(path: &Path) -> Result<()> {
    let mut parent_non_private: Option<bool> = None;
    validate_database_file(path, true, &mut |_| SidecarModePolicy::Strict)?;
    let mut strict_sidecar_policy = |db_path: &Path| {
        let non_private =
            *parent_non_private.get_or_insert_with(|| parent_has_non_private_mode(db_path));
        if non_private {
            SidecarModePolicy::AwaitInheritedTightening
        } else {
            SidecarModePolicy::Strict
        }
    };
    validate_database_file(&sqlite_sidecar(path, "-wal"), false, &mut |_| {
        strict_sidecar_policy(path)
    })?;
    validate_database_file(&sqlite_sidecar(path, "-shm"), false, &mut |_| {
        strict_sidecar_policy(path)
    })
}

#[cfg(windows)]
pub fn validate_database_files(path: &Path) -> Result<()> {
    validate_database_file(path, true, &mut |_| SidecarModePolicy::Strict)?;
    validate_after_commit(path)
}

// The main file was checked before COMMIT and remains pinned by SQLite
// on Windows. Only the sidecars can have been created by this commit.
#[cfg(windows)]
pub(crate) fn validate_after_commit(path: &Path) -> Result<()> {
    let mut parent_non_private: Option<bool> = None;
    let mut tighten_sidecar_policy = |db_path: &Path| {
        let non_private =
            *parent_non_private.get_or_insert_with(|| parent_has_non_private_mode(db_path));
        if non_private {
            SidecarModePolicy::TightenInherited
        } else {
            SidecarModePolicy::Strict
        }
    };
    validate_database_file(&sqlite_sidecar(path, "-wal"), false, &mut |_| {
        tighten_sidecar_policy(path)
    })?;
    validate_database_file(&sqlite_sidecar(path, "-shm"), false, &mut |_| {
        tighten_sidecar_policy(path)
    })
}

#[cfg(windows)]
fn validate_database_file(
    path: &Path,
    required: bool,
    sidecar_policy: &mut impl FnMut(&Path) -> SidecarModePolicy,
) -> Result<()> {
    use vyane_core::securefile::{
        PRIVATE_FILE_MODE, PrivateProblem, SecureTarget, make_private, private_problem,
    };

    let allow_access_denied = !required;

    match retry_windows_transient(
        || std::fs::symlink_metadata(path),
        |error| is_transient_windows_io(error, allow_access_denied),
    ) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(StoreError::InvalidInput(
                "database files must not be symlinks".into(),
            ));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(StoreError::InvalidInput(
                "database files must be regular files".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }

    let mut attempt = 0usize;
    loop {
        let problem = match private_problem(SecureTarget::Path(path), None, false) {
            Ok(problem) => problem,
            Err(error) if !required && error.io_kind() == Some(std::io::ErrorKind::NotFound) => {
                return Ok(());
            }
            Err(error) if is_transient_windows_securefile(&error, allow_access_denied) => {
                if let Some(&delay) = WINDOWS_TRANSIENT_RETRY_DELAYS.get(attempt) {
                    attempt += 1;
                    std::thread::sleep(delay);
                    continue;
                }
                return Err(map_securefile_error(error));
            }
            Err(error) => return Err(map_securefile_error(error)),
        };

        match problem {
            None => return Ok(()),
            Some(PrivateProblem::Owner) => {
                return Err(StoreError::InvalidInput(
                    "database file must be owned by the current user and must not be a symlink or junction"
                        .into(),
                ));
            }
            Some(PrivateProblem::Mode) => match sidecar_policy(path) {
                SidecarModePolicy::Strict => {
                    return Err(StoreError::InvalidInput(
                        "database file permissions must be private; repair them while the store is offline"
                            .into(),
                    ));
                }
                SidecarModePolicy::AwaitInheritedTightening => {
                    if let Some(&delay) = WINDOWS_TRANSIENT_RETRY_DELAYS.get(attempt) {
                        attempt += 1;
                        std::thread::sleep(delay);
                        continue;
                    }
                    return Err(StoreError::InvalidInput(
                        "database file permissions must be private; repair them while the store is offline"
                            .into(),
                    ));
                }
                SidecarModePolicy::TightenInherited => {
                    match make_private(path, Some(PRIVATE_FILE_MODE)) {
                        Ok(()) => {
                            if let Some(&delay) = WINDOWS_TRANSIENT_RETRY_DELAYS.get(attempt) {
                                attempt += 1;
                                if attempt > 1 {
                                    std::thread::sleep(delay);
                                }
                                continue;
                            }
                            match private_problem(SecureTarget::Path(path), None, false) {
                                Ok(None) => return Ok(()),
                                Ok(Some(PrivateProblem::Owner)) => {
                                    return Err(StoreError::InvalidInput(
                                        "database file must be owned by the current user and must not be a symlink or junction"
                                            .into(),
                                    ));
                                }
                                Ok(Some(PrivateProblem::Mode)) => {
                                    return Err(StoreError::InvalidInput(
                                        "database file permissions must be private; repair them while the store is offline"
                                            .into(),
                                    ));
                                }
                                Err(error)
                                    if !required
                                        && error.io_kind()
                                            == Some(std::io::ErrorKind::NotFound) =>
                                {
                                    return Ok(());
                                }
                                Err(error) => return Err(map_securefile_error(error)),
                            }
                        }
                        Err(error)
                            if !required
                                && error.io_kind() == Some(std::io::ErrorKind::NotFound) =>
                        {
                            return Ok(());
                        }
                        Err(error)
                            if is_transient_windows_securefile(&error, allow_access_denied) =>
                        {
                            if let Some(&delay) = WINDOWS_TRANSIENT_RETRY_DELAYS.get(attempt) {
                                attempt += 1;
                                std::thread::sleep(delay);
                                continue;
                            }
                            return Err(map_securefile_error(error));
                        }
                        Err(error) => return Err(map_securefile_error(error)),
                    }
                }
            },
        }
    }
}

#[cfg(not(any(unix, windows)))]
pub fn prepare_database_path(path: &Path) -> Result<()> {
    let parent = database_parent(path);
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn validate_database_files(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn validate_database_files_strict(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn validate_after_commit(path: &Path) -> Result<()> {
    validate_database_files(path)
}
