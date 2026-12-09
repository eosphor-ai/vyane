//! Consolidated integration test binary for `vyane-protocol`.
//!
//! One binary links the crate graph once instead of once per file.

mod a2a_http;
mod a2a_http_stream;
mod acp_mcp_bridge;
mod authorized_anthropic_messages;
mod authorized_openai_chat;
mod authorized_web_search;
mod codex_app_server;
mod gemini_protocol;
mod mcp_http;
mod protocol_clients;
mod retry_after_cap;
