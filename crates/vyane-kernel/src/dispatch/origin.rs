use super::{
    DispatchExecutionOptions, DispatchOutcome, Dispatcher, PREPARED_FRESH, PreparedDispatch,
    SessionPolicy,
};
use std::sync::atomic::Ordering;
use vyane_core::origin::{DispatchOrigin, OriginClaim, OriginReceipt, OriginStore};
use vyane_core::{CancellationToken, Result, TaskSpec, VyaneError};

/// A replay does not carry the original model output.
#[derive(Debug)]
pub enum OriginDispatch {
    /// Preserve the actual outcome even when the terminal origin write
    /// fails. In that case the earlier reservation still blocks execution.
    Executed {
        outcome: Box<DispatchOutcome>,
        receipt_saved: bool,
    },
    Replay(OriginReceipt),
}

impl OriginDispatch {
    /// This source key is consumed even if persistence is incomplete.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        false
    }
}

impl Dispatcher {
    /// Reserve a source key before entering a single non-streaming dispatch.
    ///
    /// The first request wins. Neither a failed write nor an unresolved claim
    /// authorizes a retry. A crash after reservation can leave a request that
    /// never ran; this is not exactly-once execution. Use the same trusted
    /// store and owner for every submission from a source.
    ///
    /// This controls logical admission only. A single executor attempt can
    /// send several HTTP requests through protocol or transport retries.
    /// Callers requiring single-send behavior must verify the actual factory
    /// and client path disables automatic retries and redirects before
    /// admission, and reject unsupported paths without falling back to
    /// ordinary clients. This method cannot enforce that transport policy.
    ///
    /// A named session must have a direct transcript attributable in full
    /// to this owner, target and effective route. Factories must attest to
    /// the route at admission. Old, mixed or unverified history is refused
    /// after reservation. Native handles require separate live authority.
    pub async fn dispatch_prepared_once(
        &self,
        task: &TaskSpec,
        prepared: PreparedDispatch,
        cancel: CancellationToken,
        origin: &DispatchOrigin,
        store: &dyn OriginStore,
    ) -> Result<OriginDispatch> {
        self.validate_prepared_provenance(&prepared)?;
        if prepared.snapshot.targets.len() != 1
            || prepared.lifecycle.load(Ordering::Acquire) != PREPARED_FRESH
            || task.sandbox != prepared.execution_scope.requested_sandbox
            || task.native_resume.is_some()
            || (task.session.is_some()
                && prepared.admitted[0].bound.transport != vyane_core::AdapterTransport::DirectHttp)
        {
            return Err(VyaneError::unsupported(
                "origin dispatch requires a fresh single-target plan without native resume",
            ));
        }
        if let OriginClaim::Replay(receipt) = store
            .claim(&self.owner, origin, prepared.execution_id())
            .await?
        {
            return Ok(OriginDispatch::Replay(receipt));
        }
        let outcome = self
            .dispatch_prepared_inner(
                task,
                prepared,
                None,
                DispatchExecutionOptions::default(),
                cancel,
                SessionPolicy::ContinueExisting,
            )
            .await?;
        let receipt = OriginReceipt {
            run_id: outcome.record.run_id.clone(),
            status: Some(outcome.record.status),
            persistence_complete: outcome.persistence.is_complete(),
        };
        let receipt_saved = store.finish(&self.owner, origin, receipt).await.is_ok();
        Ok(OriginDispatch::Executed {
            outcome: Box::new(outcome),
            receipt_saved,
        })
    }
}
