//! Consolidated integration test binary for `vyane-service`.
//!
//! One binary links the crate graph once instead of once per file.

#[path = "../common/mod.rs"]
mod common;

mod broadcast_compare;
mod collab_event;
mod collab_runner;
mod decompose_runner;
mod durable_wake_service;
mod gemini_direct_http;
mod harness_lifecycle;
mod history_cost;
mod identifier_consistency;
mod request_effort;
mod rules_manifest_service;
mod service_assembly_wiring;
mod service_execution_options;
