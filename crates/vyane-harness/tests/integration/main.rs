//! Consolidated integration test binary for `vyane-harness`.
//!
//! Standalone targets remain only where a custom harness (`codex_app_server`)
//! or process-global CWD mutation (`binaries_probe_spawn`) requires process isolation.

mod agents_md;
#[cfg(unix)]
mod agents_md_preamble;
mod agy;
#[cfg(unix)]
mod codebuddy;
#[cfg(unix)]
mod cursor_cli;
#[cfg(unix)]
mod fake_cli;
#[cfg(unix)]
mod generic_cli;
mod generic_placeholder_once;
mod grok_build;
#[cfg(unix)]
mod kimi_code;
mod native_cli;
mod native_turn_driver;
#[cfg(unix)]
mod opencode;
#[cfg(unix)]
mod parse_usage_shapes;
mod permission_floor;
mod resident_output_cap;
#[cfg(target_os = "macos")]
mod sandbox_seatbelt_smoke;
mod sandbox_spawn;
mod sandbox_wrap;
mod text_edit;
#[cfg(target_os = "linux")]
mod trusted_commands;
#[cfg(target_os = "linux")]
mod trusted_files;
mod trusted_web_fetch;
mod trusted_web_search;
#[cfg(windows)]
mod windows_job_containment;
#[cfg(windows)]
mod windows_start_gate;
