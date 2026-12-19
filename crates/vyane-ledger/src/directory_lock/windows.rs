//! Windows checkout lock binding. The lock key stays compatible with other
//! writers, while the handles keep the exact requested directory in place.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use vyane_core::{PinnedWorkspace, SecureFileError, pin_workspace_directory};

pub(super) type Workspace = Arc<PinnedWorkspace>;

fn pin_error(error: SecureFileError) -> io::Error {
    io::Error::new(error.io_kind().unwrap_or(io::ErrorKind::InvalidData), error)
}

pub(super) fn pin(workdir: &Path) -> io::Result<(Workspace, PathBuf)> {
    if workdir.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty workdir"));
    }
    // Pin the original input before resolving aliases. Canonicalizing first
    // would hide a junction from the component checks.
    let workspace = pin_workspace_directory(workdir).map_err(pin_error)?;
    let root = checked_root(workspace.ordinary_path())?;
    Ok((Arc::new(workspace), root))
}

fn checked_root(workdir: &Path) -> io::Result<PathBuf> {
    for ancestor in workdir.ancestors() {
        // An inaccessible marker cannot be treated as a missing marker.
        if ancestor.join(".git").try_exists()? {
            return Ok(ancestor.to_owned());
        }
    }
    Ok(workdir.to_owned())
}

pub(super) fn verify(workspace: &PinnedWorkspace, root: &str) -> io::Result<()> {
    // Recheck the full frozen identity and attributes after waiting. Pins
    // prevent renames, but .git can still appear or disappear inside a directory.
    workspace.verify().map_err(pin_error)?;
    if checked_root(workspace.ordinary_path())? != Path::new(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checkout root changed while acquiring the directory lock",
        ));
    }
    Ok(())
}
