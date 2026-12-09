//! Consolidated integration test binary for `vyane-workflow`.
//!
//! One binary links the crate graph once instead of once per file.

mod decomposition_workflow;
mod render_failure_lifecycle;
mod source_materialization_budgets;
mod template_render_budget;
mod workflow_acceptance;
mod worktree_isolation;
mod worktree_plan;
