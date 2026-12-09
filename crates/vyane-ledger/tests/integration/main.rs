//! Consolidated integration test binary for `vyane-ledger`.
//!
//! One binary links the crate graph once instead of once per file.

mod audit;
mod audit_append_boundary;
mod directory_lock;
mod event_log;
mod history_archive;
mod jsonl_ledger;
mod live_ledger_boundary;
mod run_record_contract;
mod session_securefile;
mod session_store;
