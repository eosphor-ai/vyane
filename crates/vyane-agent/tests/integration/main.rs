//! Consolidated integration test binary for `vyane-agent`.
//!
//! One binary links the crate graph once instead of once per file.

#[path = "../common/mod.rs"]
mod common;

mod completion_contract;
mod concurrency_hammer;
mod execution_permit_contract;
mod store_contract;
