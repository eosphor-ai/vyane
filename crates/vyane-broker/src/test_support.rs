//! Test-only fixtures; the shared source is
//! `test-support/fixtures.rs` at the workspace root.

#[path = "../../../test-support/fixtures.rs"]
mod fixtures;

#[allow(unused_imports)]
pub use fixtures::*;
