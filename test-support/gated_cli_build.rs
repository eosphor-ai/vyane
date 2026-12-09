//! Windows test helpers for the lifecycle start-gate fixture in `gated_cli.rs`.
//!
//! This file belongs to no package. Windows integration tests include it with
//! `#[path]`. It compiles the std-only fixture with the installed `rustc`
//! (honouring the linker and `RUSTFLAGS` the surrounding build used) and
//! identifies fixture processes by pid plus creation time, so a reused pid is
//! never mistaken for, or treated as, a process the test started.

#![allow(clippy::unwrap_used, dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Compile the fixture into `directory` as `name` (plus the platform suffix)
/// and set its initial `mode`.
pub fn build_gated_cli(directory: &Path, name: &str, mode: &str) -> PathBuf {
    let binary = directory.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-support/gated_cli.rs");
    let mut compiler = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    compiler
        .arg(&source)
        .arg("--edition=2024")
        .arg("-o")
        .arg(&binary);
    if let Some(linker) = std::env::var_os("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER") {
        compiler
            .arg("-C")
            .arg(format!("linker={}", linker.to_string_lossy()));
    }
    if let Ok(flags) = std::env::var("RUSTFLAGS") {
        compiler.args(flags.split_whitespace());
    }
    let output = compiler.output().unwrap();
    assert!(
        output.status.success(),
        "compiling the gated CLI fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    set_mode(directory, mode);
    binary
}

pub fn set_mode(directory: &Path, mode: &str) {
    std::fs::write(directory.join("mode"), mode).unwrap();
}

/// Whether the fixture leader ever ran in `directory`.
pub fn ran(directory: &Path) -> bool {
    directory.join("ran").exists()
}

/// Wait for a pid file the fixture publishes atomically.
pub fn wait_for_pid_file(path: &Path, budget: Duration) -> Option<u32> {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
        {
            return Some(pid);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One exact process generation: a pid plus its creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Birth {
    pub pid: u32,
    pub created: u64,
}

impl Birth {
    /// Read the creation time of a process the caller knows it started.
    pub fn capture(pid: u32) -> Self {
        let created = vyane_core::proc::windows_process_start_time(i64::from(pid))
            .unwrap_or_else(|error| panic!("read creation time of pid {pid}: {error}"));
        Self { pid, created }
    }

    /// Whether this exact generation still runs. A reused pid has another
    /// creation time and reads as gone.
    pub fn alive(self) -> bool {
        vyane_core::proc::windows_process_start_time(i64::from(self.pid))
            .is_ok_and(|created| created == self.created)
    }

    pub fn wait_dead(self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        loop {
            if !self.alive() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Terminate this exact generation if it still runs. Used only for
    /// cleanup after a failed assertion; it never touches a reused pid.
    pub fn kill_exact(self) {
        let _ = vyane_core::proc::kill_exact_process(i64::from(self.pid), self.created);
    }
}

/// Kills every recorded generation on drop, so a failing test leaves none of
/// its own fixture processes running.
#[derive(Default)]
pub struct ExactCleanup(pub Vec<Birth>);

impl Drop for ExactCleanup {
    fn drop(&mut self) {
        for birth in &self.0 {
            birth.kill_exact();
        }
    }
}
