//! A transcript can outlive an unsuccessful attempt on a different target.
//! Bind the entire versioned session and its actual transcript target together.
//! This detects mismatched files within the trusted session store. A digest
//! does not authenticate files supplied by another principal.

use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vyane_core::securefile::{OpenFlags, open_nofollow};
use vyane_core::{ErrorKind, Result, Role, SessionUpdate, Target, VyaneError};

use super::{
    DiskNativeSession, SessionEnvelope, sync_directory, verify_private_file, write_private_atomic,
};

const MAX_BYTES: u64 = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    target: Target,
    digest: String,
}

fn digest(session: &SessionEnvelope, target: &Target) -> serde_json::Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"vyane.transcript.v1\0");
    serde_json::to_writer(&mut hash, &(session, target))?;
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) fn verified_target(path: &Path, session: &SessionEnvelope) -> Option<Target> {
    if session.record.transcript.is_empty()
        || !matches!(session.native_session, DiskNativeSession::Absent)
    {
        return None;
    }
    let file = open_nofollow(path, OpenFlags::RDONLY, 0).ok()?;
    verify_private_file(&file, path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let proof: Proof = serde_json::from_reader(file.take(MAX_BYTES + 1)).ok()?;
    if proof.target.harness.is_some() || proof.digest != digest(session, &proof.target).ok()? {
        return None;
    }
    Some(proof.target)
}

pub(super) fn next_target(
    path: &Path,
    previous: Option<&SessionEnvelope>,
    update: &SessionUpdate,
) -> Option<Target> {
    if update.native_session_id.is_some()
        || previous.is_some_and(|s| !matches!(s.native_session, DiskNativeSession::Absent))
    {
        return None;
    }
    let prior = previous.and_then(|session| verified_target(path, session));
    match update.transcript_delta.as_slice() {
        // Cancellation and failure still update the last attempted target.
        [] => prior,
        [user, assistant]
            if user.role == Role::User
                && assistant.role == Role::Assistant
                && update.target.harness.is_none()
                && (previous.is_none_or(|s| s.record.transcript.is_empty())
                    || prior.as_ref() == Some(&update.target)) =>
        {
            Some(update.target.clone())
        }
        // Never rebind a mixed transcript or infer ownership from its last turn.
        _ => None,
    }
}

pub(super) fn publish(
    root: &Path,
    key: &str,
    path: &Path,
    session: &SessionEnvelope,
    target: Target,
) -> Result<()> {
    let uncertain = || {
        VyaneError::new(
            ErrorKind::Indeterminate,
            "session committed but transcript provenance could not be confirmed",
        )
    };
    let digest = digest(session, &target).map_err(|_| uncertain())?;
    let bytes = serde_json::to_vec(&Proof { target, digest }).map_err(|_| uncertain())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(uncertain());
    }
    write_private_atomic(root, key, path, &bytes, sync_directory).map_err(|_| uncertain())
}
