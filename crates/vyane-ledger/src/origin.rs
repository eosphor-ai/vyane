//! Durable origin receipts, independent of history rotation and session updates.
//! Use a dedicated directory within the trusted data root. Deleting or rolling
//! back this directory loses deduplication evidence.

use std::io::{ErrorKind as IoKind, Read, Write};
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use vyane_core::identifier::validate_identifier;
use vyane_core::origin::{DispatchOrigin, OriginClaim, OriginReceipt, OriginStore};
use vyane_core::securefile::{OpenFlags, open_nofollow, replace};
use vyane_core::{ErrorKind, Result, VyaneError};

use crate::session::{
    acquire_exclusive_lock, create_private_file, open_private_lock, secure_directory,
    sync_directory, verify_private_file,
};

pub struct FsOriginStore {
    root: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    version: u8,
    key: String,
    receipt: OriginReceipt,
}

fn unavailable() -> VyaneError {
    VyaneError::new(
        ErrorKind::Indeterminate,
        "cannot verify dispatch origin state; do not redispatch",
    )
}

fn key(owner: &str, origin: &DispatchOrigin) -> Result<String> {
    validate_identifier("owner", owner, 256).map_err(|err| VyaneError::config(err.to_string()))?;
    let (namespace, id) = origin.components();
    let mut hash = Sha256::new();
    for value in [owner, namespace, id] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn read(path: &Path, key: &str) -> Result<Option<OriginReceipt>> {
    let file = match open_nofollow(path, OpenFlags::RDONLY, 0) {
        Ok(file) => file,
        Err(err) if err.io_kind() == Some(IoKind::NotFound) => return Ok(None),
        Err(_) => return Err(unavailable()),
    };
    verify_private_file(&file, path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 1024 {
        return Err(unavailable());
    }
    let entry: Entry = serde_json::from_reader(file.take(1025)).map_err(|_| unavailable())?;
    if entry.version != 1
        || entry.key != key
        || Uuid::parse_str(&entry.receipt.run_id).is_err()
        || (entry.receipt.status.is_none() && entry.receipt.persistence_complete)
    {
        return Err(unavailable());
    }
    Ok(Some(entry.receipt))
}

fn publish(root: &Path, path: &Path, entry: &Entry) -> Result<()> {
    let temp = root.join(format!(".{}.tmp", Uuid::now_v7()));
    let mut file = create_private_file(&temp)?;
    let result = (|| {
        file.write_all(&serde_json::to_vec(entry).map_err(|_| unavailable())?)?;
        file.sync_all()?;
        drop(file);
        replace(&temp, path).map_err(|_| unavailable())?;
        sync_directory(root)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

impl FsOriginStore {
    /// Supply a dedicated, persistent directory. The store manages its
    /// permissions and retains claims independently of run history.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    // Serialize only short metadata transactions. Never hold a file lock
    // across a model call. A dropped future leaves its published claim intact.
    async fn transact<T: Send + 'static>(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        update: impl FnOnce(Option<OriginReceipt>) -> Result<(T, Option<OriginReceipt>)>
        + Send
        + 'static,
    ) -> Result<T> {
        let root = self.root.clone();
        let key = key(owner, origin)?;
        tokio::task::spawn_blocking(move || {
            secure_directory(&root)?;
            let lock = open_private_lock(&root.join(".lock"))?;
            acquire_exclusive_lock(&lock)?;
            let path = root.join(format!("{key}.json"));
            let (result, write) = update(read(&path, &key)?)?;
            if let Some(receipt) = write {
                publish(
                    &root,
                    &path,
                    &Entry {
                        version: 1,
                        key,
                        receipt,
                    },
                )?;
            }
            Ok(result)
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|_: VyaneError| unavailable())
    }
}

#[async_trait]
impl OriginStore for FsOriginStore {
    async fn claim(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        run_id: &str,
    ) -> Result<OriginClaim> {
        let run_id = Uuid::parse_str(run_id)
            .map_err(|_| VyaneError::config("invalid execution id"))?
            .to_string();
        self.transact(owner, origin, move |current| match current {
            Some(receipt) => Ok((OriginClaim::Replay(receipt), None)),
            None => Ok((
                OriginClaim::Reserved,
                Some(OriginReceipt {
                    run_id,
                    status: None,
                    persistence_complete: false,
                }),
            )),
        })
        .await
    }

    async fn finish(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        receipt: OriginReceipt,
    ) -> Result<()> {
        self.transact(owner, origin, move |current| {
            let current = current.ok_or_else(unavailable)?;
            if current.run_id != receipt.run_id
                || current.status.is_some()
                || receipt.status.is_none()
            {
                return Err(unavailable());
            }
            Ok(((), Some(receipt)))
        })
        .await
    }
}
