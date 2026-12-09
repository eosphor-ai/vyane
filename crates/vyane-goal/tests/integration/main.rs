//! Consolidated integration test binary for `vyane-goal`.
//!
//! One binary links the crate graph once instead of once per file.

#[path = "../common/mod.rs"]
mod common;

mod claim_lease;
mod continuity;
mod continuity_projection;
mod event_replay;
mod goal_verifier_p2;
mod pursuit;
mod rerun_containment;
mod roundtable;
mod store_contract;
mod takeover_approval;
