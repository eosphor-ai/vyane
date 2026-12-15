//! Atomic, version-checked writes to a trusted TOML profile configuration file.
//!
//! Safety guarantees:
//! * **Optimistic concurrency**: callers read a 64-char SHA-256 hex version
//!   via [`profile_config_version`] and pass it as
//!   [`ProfileEdit::expected_version`]. A stale version fails with
//!   [`ProfileWriteError::Conflict`] before modifying anything.
//! * **Symlink discipline**: symlinks are refused with
//!   [`ProfileWriteError::UntrustedSymlink`] unless `trusted_roots` explicitly
//!   contains an ancestor of the canonical target; when trusted, the target is
//!   resolved once up front so backups and atomic replacements happen beside
//!   the real file without detaching the link.
//! * **Private backup + atomic publish**: writes a private backup copy
//!   (`<file>.bak-<nanos>-<seq>`), stages the validated replacement in a
//!   private sibling temp file, publishes atomically via
//!   [`vyane_core::securefile::replace`], and calls
//!   [`vyane_core::securefile::fsync_directory`].
//!
//! This module stands alone and is not wired into `vyane-service` or the CLI.

use std::io::{ErrorKind as IoErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vyane_core::HarnessKind;
use vyane_core::securefile::{
    OpenFlags, PRIVATE_FILE_MODE, fsync_directory, make_private, open_nofollow, replace,
};
use vyane_core::text::sha256_hex;

use crate::layer::{LayerTrust, classify_config_path_trust};

/// Maximum Unicode scalar values allowed in a model identifier.
pub const MAX_MODEL_LEN: usize = 200;

/// Maximum Unicode scalar values allowed in a profile description.
pub const MAX_DESCRIPTION_LEN: usize = 2000;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors returned by [`profile_config_version`], [`apply_profile_edit`], and
/// starter config file writing.
#[derive(Debug, Error)]
pub enum ProfileWriteError {
    #[error("profile config not found: {0}")]
    NotFound(String),
    #[error("invalid profile edit: {0}")]
    Validation(String),
    #[error("profile config conflict: {0}")]
    Conflict(String),
    #[error("untrusted symlink: {0}")]
    UntrustedSymlink(String),
    #[error("profile config I/O error: {0}")]
    Io(String),
}

/// Scoped edit applied to one `[profiles.<name>]` table in a TOML config file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEdit {
    pub profile: String,
    pub model: Option<String>,
    pub models: Option<Vec<String>>,
    pub description: Option<String>,
    pub harness: Option<String>,
    pub allow_explicit_harness: Option<bool>,
    pub expected_version: Option<String>,
}

/// Summary of a completed [`apply_profile_edit`] write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileEditOutcome {
    pub resolved_path: PathBuf,
    pub backup_path: PathBuf,
    pub previous_version: String,
    pub new_version: String,
}

/// Compute the lowercase 64-hex SHA-256 content version of `path`.
///
/// Refuses symlinks unless `trusted_roots` explicitly includes an ancestor of
/// the canonical target.
pub fn profile_config_version(
    path: &Path,
    trusted_roots: Option<&[PathBuf]>,
) -> Result<String, ProfileWriteError> {
    let resolved = resolve_target_path(path, trusted_roots)?;
    let bytes = std::fs::read(&resolved)
        .map_err(|err| ProfileWriteError::Io(format!("read {}: {err}", resolved.display())))?;
    Ok(sha256_hex(&bytes))
}

/// Normalize a default `model` and optional `models` roster: trims whitespace,
/// drops blanks, deduplicates preserving insertion order, and promotes the
/// first entry as the deterministic default.
#[must_use]
pub fn normalize_provider_models(
    model: Option<&str>,
    models: Option<&[String]>,
) -> (String, Vec<String>) {
    let mut ordered: Vec<String> = Vec::new();
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !ordered.iter().any(|existing| existing == trimmed) {
            ordered.push(trimmed.to_owned());
        }
    };

    if let Some(m) = model {
        push_unique(m);
    }
    if let Some(list) = models {
        for item in list {
            push_unique(item);
        }
    }

    match ordered.first() {
        Some(first) => (first.clone(), ordered),
        None => (String::new(), Vec::new()),
    }
}

/// Apply `edit` atomically to `[profiles.<profile>]` in `path`.
pub fn apply_profile_edit(
    path: &Path,
    edit: &ProfileEdit,
    trusted_roots: Option<&[PathBuf]>,
) -> Result<ProfileEditOutcome, ProfileWriteError> {
    let profile_name = edit.profile.trim();
    if profile_name.is_empty() || contains_control_chars(profile_name) {
        return Err(ProfileWriteError::Validation(
            "profile name must be non-empty and free of control characters".to_owned(),
        ));
    }
    if edit.model.is_none()
        && edit.models.is_none()
        && edit.description.is_none()
        && edit.harness.is_none()
        && edit.allow_explicit_harness.is_none()
    {
        return Err(ProfileWriteError::Validation(
            "at least one of model, models, description, harness, or allow_explicit_harness must be provided"
                .to_owned(),
        ));
    }

    if (edit.harness.is_some() || edit.allow_explicit_harness.is_some())
        && classify_config_path_trust(path) == LayerTrust::ProjectUntrusted
    {
        return Err(ProfileWriteError::Validation(
            "harness and allow_explicit_harness can only be written to a trusted user config file, not project .vyane/config.toml"
                .to_owned(),
        ));
    }

    let validated_model = edit
        .model
        .as_deref()
        .map(|raw| validate_model_name(raw, "model"))
        .transpose()?;
    let validated_models = match edit.models.as_deref() {
        Some(items) => {
            if items.is_empty() {
                return Err(ProfileWriteError::Validation(
                    "models list must not be empty when provided".to_owned(),
                ));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(validate_model_name(item, "models entry")?);
            }
            Some(out)
        }
        None => None,
    };
    let validated_description = edit
        .description
        .as_deref()
        .map(validate_description)
        .transpose()?;
    let validated_harness = edit
        .harness
        .as_deref()
        .map(validate_harness_name)
        .transpose()?;

    let resolved = resolve_target_path(path, trusted_roots)?;
    if (validated_harness.is_some() || edit.allow_explicit_harness.is_some())
        && classify_config_path_trust(&resolved) == LayerTrust::ProjectUntrusted
    {
        return Err(ProfileWriteError::Validation(
            "harness and allow_explicit_harness can only be written to a trusted user config file, not project .vyane/config.toml"
                .to_owned(),
        ));
    }
    let original_bytes = std::fs::read(&resolved)
        .map_err(|err| ProfileWriteError::Io(format!("read {}: {err}", resolved.display())))?;
    let previous_version = sha256_hex(&original_bytes);

    if let Some(expected) = edit.expected_version.as_deref()
        && expected != previous_version
    {
        return Err(ProfileWriteError::Conflict(format!(
            "expected version {expected}, found {previous_version}"
        )));
    }

    let original_text = std::str::from_utf8(&original_bytes)
        .map_err(|err| ProfileWriteError::Validation(format!("config is not UTF-8: {err}")))?;
    let mut doc: toml::Value = toml::from_str(original_text)
        .map_err(|err| ProfileWriteError::Validation(format!("invalid TOML config: {err}")))?;

    let profile_table = doc
        .as_table_mut()
        .and_then(|root| root.get_mut("profiles"))
        .and_then(toml::Value::as_table_mut)
        .and_then(|profiles| profiles.get_mut(profile_name))
        .and_then(toml::Value::as_table_mut)
        .ok_or_else(|| ProfileWriteError::NotFound(format!("unknown profile `{profile_name}`")))?;

    if let Some(desc) = validated_description {
        profile_table.insert("description".to_owned(), toml::Value::String(desc));
    }
    if let Some(harness) = validated_harness {
        profile_table.insert("harness".to_owned(), toml::Value::String(harness));
    }
    if let Some(allow) = edit.allow_explicit_harness {
        profile_table.insert(
            "allow_explicit_harness".to_owned(),
            toml::Value::Boolean(allow),
        );
    }

    if validated_model.is_some() || validated_models.is_some() {
        let (default_model, normalized_models) =
            normalize_provider_models(validated_model.as_deref(), validated_models.as_deref());
        profile_table.insert("model".to_owned(), toml::Value::String(default_model));
        if validated_models.is_some() {
            profile_table.insert(
                "models".to_owned(),
                toml::Value::Array(
                    normalized_models
                        .into_iter()
                        .map(toml::Value::String)
                        .collect(),
                ),
            );
        }
    }

    let rendered = toml::to_string_pretty(&doc)
        .map_err(|err| ProfileWriteError::Io(format!("serialize TOML config: {err}")))?;
    // Verify the serialized output parses cleanly before writing.
    let _: toml::Value = toml::from_str(&rendered)
        .map_err(|err| ProfileWriteError::Io(format!("re-parse serialized TOML config: {err}")))?;
    let new_bytes = rendered.as_bytes();
    let new_version = sha256_hex(new_bytes);

    let parent = resolved
        .parent()
        .ok_or_else(|| ProfileWriteError::Io(format!("{} has no parent", resolved.display())))?;
    let file_name = resolved
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ProfileWriteError::Io(format!("{} has non-UTF-8 filename", resolved.display()))
        })?;

    let backup_path = next_backup_path(parent, file_name);
    write_new_private_file(&backup_path, &original_bytes)?;
    publish_private_atomic(parent, file_name, &resolved, new_bytes)?;

    Ok(ProfileEditOutcome {
        resolved_path: resolved,
        backup_path,
        previous_version,
        new_version,
    })
}

pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), ProfileWriteError> {
    let mut file = open_nofollow(
        path,
        OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL,
        PRIVATE_FILE_MODE,
    )
    .map_err(|err| ProfileWriteError::Io(format!("create {}: {err}", path.display())))?;

    let write_res = (|| -> Result<(), ProfileWriteError> {
        make_private(path, Some(PRIVATE_FILE_MODE))
            .map_err(|err| ProfileWriteError::Io(format!("restrict {}: {err}", path.display())))?;
        file.write_all(bytes)
            .map_err(|err| ProfileWriteError::Io(format!("write {}: {err}", path.display())))?;
        file.sync_all()
            .map_err(|err| ProfileWriteError::Io(format!("sync {}: {err}", path.display())))?;
        Ok(())
    })();

    drop(file);
    if write_res.is_err() {
        let _ = std::fs::remove_file(path);
    }
    write_res
}

pub(crate) fn publish_private_atomic(
    parent: &Path,
    file_name: &str,
    dest: &Path,
    bytes: &[u8],
) -> Result<(), ProfileWriteError> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    write_new_private_file(&tmp_path, bytes)?;
    if let Err(err) = replace(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ProfileWriteError::Io(format!(
            "replace {}: {err}",
            dest.display()
        )));
    }
    fsync_directory(parent)
        .map_err(|err| ProfileWriteError::Io(format!("fsync {}: {err}", parent.display())))?;
    Ok(())
}

fn next_backup_path(parent: &Path, file_name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!("{file_name}.bak-{nanos}-{seq}"))
}

fn resolve_target_path(
    path: &Path,
    trusted_roots: Option<&[PathBuf]>,
) -> Result<PathBuf, ProfileWriteError> {
    let leaf_meta = std::fs::symlink_metadata(path).map_err(|err| match err.kind() {
        IoErrorKind::NotFound => ProfileWriteError::NotFound(path.display().to_string()),
        _ => ProfileWriteError::Io(format!("stat {}: {err}", path.display())),
    })?;

    if leaf_meta.file_type().is_symlink() {
        let canonical = std::fs::canonicalize(path).map_err(|err| match err.kind() {
            IoErrorKind::NotFound => {
                ProfileWriteError::NotFound(format!("dangling symlink {}", path.display()))
            }
            _ => ProfileWriteError::Io(format!("resolve symlink {}: {err}", path.display())),
        })?;
        if !canonical.is_file() {
            return Err(ProfileWriteError::NotFound(format!(
                "{} does not resolve to a regular file",
                path.display()
            )));
        }
        let Some(roots) = trusted_roots else {
            return Err(ProfileWriteError::UntrustedSymlink(format!(
                "{} is a symlink and no trusted_roots were provided",
                path.display()
            )));
        };
        let mut matched_root = false;
        for root in roots {
            if let Ok(canon_root) = std::fs::canonicalize(root)
                && (canonical == canon_root || canonical.starts_with(&canon_root))
            {
                matched_root = true;
                break;
            }
        }
        if !matched_root {
            return Err(ProfileWriteError::UntrustedSymlink(format!(
                "{} resolves outside trusted roots",
                path.display()
            )));
        }
        return Ok(canonical);
    }

    // Also verify no-follow via `securefile::open_nofollow` so Windows
    // junctions/reparse links cannot slip past `symlink_metadata`.
    match open_nofollow(path, OpenFlags::RDONLY, 0) {
        Ok(_file) => {}
        Err(err) => {
            if err.io_kind() == Some(IoErrorKind::NotFound) {
                return Err(ProfileWriteError::NotFound(path.display().to_string()));
            }
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("symbolic link")
            {
                return Err(ProfileWriteError::UntrustedSymlink(format!(
                    "{} rejected by open_nofollow: {err}",
                    path.display()
                )));
            }
            return Err(ProfileWriteError::Io(format!(
                "open {}: {err}",
                path.display()
            )));
        }
    }

    if !leaf_meta.file_type().is_file() {
        return Err(ProfileWriteError::NotFound(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(path.to_path_buf())
}

fn validate_model_name(raw: &str, location: &str) -> Result<String, ProfileWriteError> {
    if contains_control_chars(raw) {
        return Err(ProfileWriteError::Validation(format!(
            "{location} must not contain control characters or newlines"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProfileWriteError::Validation(format!(
            "{location} must be a non-empty model name"
        )));
    }
    if trimmed.chars().count() > MAX_MODEL_LEN {
        return Err(ProfileWriteError::Validation(format!(
            "{location} must be at most {MAX_MODEL_LEN} characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_harness_name(raw: &str) -> Result<String, ProfileWriteError> {
    if contains_control_chars(raw) {
        return Err(ProfileWriteError::Validation(
            "harness must not contain control characters or newlines".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProfileWriteError::Validation(
            "harness must be non-empty".to_owned(),
        ));
    }
    if trimmed.chars().any(|ch| ch.is_ascii_uppercase()) {
        return Err(ProfileWriteError::Validation(format!(
            "harness `{trimmed}` must be lowercase"
        )));
    }
    if trimmed != "none" && !HarnessKind::from(trimmed).is_supported_cli() {
        return Err(ProfileWriteError::Validation(format!(
            "unsupported harness `{trimmed}`; expected `none` or a supported CLI harness"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_description(raw: &str) -> Result<String, ProfileWriteError> {
    if contains_control_chars(raw) {
        return Err(ProfileWriteError::Validation(
            "description must not contain control characters or newlines".to_owned(),
        ));
    }
    if raw.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(ProfileWriteError::Validation(format!(
            "description must be at most {MAX_DESCRIPTION_LEN} characters"
        )));
    }
    Ok(raw.to_owned())
}

fn contains_control_chars(s: &str) -> bool {
    s.chars().any(|ch| ch < '\x20' || ch == '\x7f')
}
