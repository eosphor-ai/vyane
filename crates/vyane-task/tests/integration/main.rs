//! Consolidated integration test binary for `vyane-task`.
//!
//! One binary links the crate graph once instead of once per file.

#[path = "../common/mod.rs"]
mod common;

mod concurrency_hammer;
mod dispatch_contract;
mod store_contract;
