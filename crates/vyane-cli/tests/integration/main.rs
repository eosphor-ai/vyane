//! Consolidated integration test binary for `vyane-cli`.
//!
//! Standalone targets remain for targets invoked explicitly via `--test <name>`
//! in CI (`daemon_*_acceptance`, `detach_acceptance`) and offline parity scripts
//! (`parity_manifest`, `parity_c0`).

#[path = "../common/mod.rs"]
mod common;

mod a2a_acceptance;
mod a2a_http_acceptance;
mod a2a_http_resubscribe_acceptance;
mod a2a_http_subscribe_acceptance;
mod acp_echo_acceptance;
mod acp_permission_acceptance;
mod acp_real_dispatch;
mod acp_runtime_wiring;
mod archive_acceptance;
mod auth_route_acceptance;
mod broadcast_compare_acceptance;
mod check_json_acceptance;
mod clean_acceptance;
mod cli_acceptance;
mod cli_contract;
mod codex_fast_acceptance;
mod collaborate_acceptance;
mod configured_cost_acceptance;
mod cost_acceptance;
mod decompose_acceptance;
mod dispatch_events_acceptance;
mod dispatch_input_acceptance;
mod engineering_dispatch;
mod env_clear_coverage_guard;
mod explicit_dispatch_and_quota_acceptance;
mod export_acceptance;
mod feedback_outcomes_acceptance;
mod goal_acceptance;
mod harness_detect_acceptance;
mod harness_provider_target_acceptance;
mod history_archives_provenance_acceptance;
mod history_cost_acceptance;
mod history_duration_acceptance;
mod history_local_filters_acceptance;
mod history_provider_duration_acceptance;
mod history_since_acceptance;
mod history_stats_acceptance;
mod history_until_acceptance;
mod history_usage_acceptance;
mod history_zero_limit_acceptance;
mod init_cli_acceptance;
mod mcp_http_acceptance;
mod mcp_smoke_acceptance;
mod mcp_workflow_plan_acceptance;
mod presence_acceptance;
mod profile_cli_acceptance;
mod quota_route_acceptance;
mod quota_snapshot_acceptance;
mod request_effort_acceptance;
mod rest_decompose_acceptance;
mod roundtable_acceptance;
mod route_normalization_acceptance;
mod rules_manifest_cli_acceptance;
mod sandbox_agy_acceptance;
mod sandbox_orphans_acceptance;
mod secrets_redaction_acceptance;
mod session_inspect_acceptance;
#[cfg(all(windows, target_env = "msvc"))]
mod startup_imports;
mod task_dispatch_lease_acceptance;
mod task_status_cancel_acceptance;
mod waiting_acceptance;
mod wake_dlq_acceptance;
mod workflow_plan_acceptance;
#[cfg(unix)]
mod workflow_worktree_acceptance;
