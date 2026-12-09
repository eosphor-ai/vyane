//! Consolidated integration test binary for `vyane-config`.
//!
//! One binary links the crate graph once instead of once per file.

mod caller_exclusion;
mod example_config;
mod github_fine_grained_pat;
mod profile_lifecycle;
mod roundtrip_and_secrets;
mod rules_manifest;
mod secret_broker;
mod security_policy;
