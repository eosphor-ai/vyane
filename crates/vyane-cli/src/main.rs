//! The `vyane` binary: the assembler that wires config, protocol clients,
//! harnesses, kernel orchestration and local persistence behind a CLI.

mod a2a;
mod a2a_http;
mod acp;
#[cfg(target_os = "linux")]
mod agent_host;
#[cfg(target_os = "linux")]
mod agent_process;
#[cfg(target_os = "linux")]
mod agent_spool;
mod api;
mod api_decompose;
mod app;
mod approval;
mod archive;
mod clean;
mod cli;
mod collaborate_cmd;
mod command;
mod daemon;
#[cfg(target_os = "linux")]
mod daemon_agent;
mod daemon_client;
mod daemon_goal;
mod daemon_workflow;
mod decompose_cmd;
mod dispatch_events;
mod dispatch_input;
mod engineering_dispatch;
mod export;
mod factory;
mod goal;
mod goal_runtime;
mod history_view;
mod init_cmd;
mod liveness;
mod mcp_smoke;
mod mcp_task;
mod mcp_workflow;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod native_agent;
#[cfg(target_os = "linux")]
#[allow(dead_code)]
mod native_agent_spool;
mod output;
mod presence;
mod profile_cmd;
mod quota_snapshot;
mod quota_view;
mod review;
mod roundtable_cmd;
mod sandbox_cmd;
mod supervisor;
mod task;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod version_format;
mod waiting;
mod wake_dlq;
mod webhook;
mod workflow_control;

use std::process::ExitCode;

use clap::Parser;

#[tokio::main]
async fn main() -> ExitCode {
    app::init_tracing();
    match command::run(cli::Cli::parse()).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", crate::output::format_error_line(&format!("{err:#}")));
            ExitCode::from(1)
        }
    }
}
