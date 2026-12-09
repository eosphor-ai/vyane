//! Consolidated integration test binary for `vyane-mcp`.
//!
//! One binary links the crate graph once instead of once per file.

mod capabilities;
mod collaborate_tool;
mod decompose_tool;
mod http_server;
mod mcp_tools;
mod protocol_handshake;
mod roundtable_tool;
mod task_and_effort;
mod workflow_control;
