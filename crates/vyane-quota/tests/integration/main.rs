//! Consolidated integration test binary for `vyane-quota`.
//!
//! One binary links the crate graph once instead of once per file.

mod enrichment;
mod quota;
mod quota_equiv;
mod refresh_failures;
mod refresh_runner;
mod subscription_fee;
