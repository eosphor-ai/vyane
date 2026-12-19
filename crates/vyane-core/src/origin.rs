//! Caller-supplied idempotency keys for foreground dispatch.
//! The authenticated owner is supplied separately by the dispatcher.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{Result, RunStatus, VyaneError};

/// A namespace and one dispatch id. Neither field is a session id or a label.
#[derive(Clone, PartialEq, Eq)]
pub struct DispatchOrigin {
    namespace: String,
    dispatch_id: String,
}

impl DispatchOrigin {
    pub fn new(namespace: &str, dispatch_id: &str) -> Result<Self> {
        for value in [namespace, dispatch_id] {
            if value.len() > 128
                || !value
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            {
                return Err(VyaneError::config(
                    "origin components require 1-128 ASCII letters, digits or ._:- with an alphanumeric first byte",
                ));
            }
        }
        Ok(Self {
            namespace: namespace.into(),
            dispatch_id: dispatch_id.into(),
        })
    }

    #[must_use]
    pub fn components(&self) -> (&str, &str) {
        (&self.namespace, &self.dispatch_id)
    }
}

/// Minimal replay evidence. No output, prompt, or native session handle.
/// A missing status covers both in-flight and lost executions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginReceipt {
    pub run_id: String,
    pub status: Option<RunStatus>,
    pub persistence_complete: bool,
}

impl OriginReceipt {
    /// No recorded state grants authority to execute the same request again.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        false
    }
}

/// Only the creator of a durable reservation is allowed to enter execution.
pub enum OriginClaim {
    Reserved,
    Replay(OriginReceipt),
}

#[async_trait]
pub trait OriginStore: Send + Sync {
    /// Atomically create or read. Never expire an unresolved reservation.
    async fn claim(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        run_id: &str,
    ) -> Result<OriginClaim>;

    /// Publish only for the reserved run id, without replacing a terminal state.
    async fn finish(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        receipt: OriginReceipt,
    ) -> Result<()>;
}
