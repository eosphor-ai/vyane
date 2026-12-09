//! Consolidated integration test binary for `vyane-broker`.
//!
//! One binary links the crate graph once instead of once per file.
//! Standalone targets: `supervisor_contract`.

#[path = "../common/mod.rs"]
mod common;

mod agent_projector_contract;
mod broker_contract;
mod projector_contract;
mod wake_delivery;
mod wake_envelope;
mod wake_policy;
