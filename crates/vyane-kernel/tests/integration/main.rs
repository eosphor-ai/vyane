//! Consolidated integration test binary for `vyane-kernel`.
//!
//! One binary links the crate graph once instead of once per file.

mod acceptance;
mod collab_session;
mod dispatch_options;
mod retry_policy;
mod supervision;
mod warm_session_idle;
mod warm_session_manager;
