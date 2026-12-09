//! Consolidated integration test binary for `vyane-message`.
//!
//! One binary links the crate graph once instead of once per file.

#[path = "../common/mod.rs"]
mod common;

mod concurrency_hammer;
mod store_contract;
