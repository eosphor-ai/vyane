//! Bounded output collection for resident children.
//!
//! `collect_output_bounded` keeps an exact byte prefix of each stream, reports
//! truncation per stream, keeps draining past the cap so the child is not
//! blocked, and leaves `collect_output` unchanged.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use vyane_core::error::ErrorKind;
use vyane_harness::{BoundedCommandOutput, CommandOutput, OutputCap, ResidentChild};

const GRACE: Duration = Duration::from_secs(60);
const ARG_SECRET: &str = "argv-secret-hunter2";
const ENV_SECRET: &str = "env-secret-hunter2";

/// The line each flood command repeats, with the host line ending.
#[cfg(windows)]
const LINE: &str = "0123456789\r\n";
#[cfg(not(windows))]
const LINE: &str = "0123456789\n";

struct HostCommand {
    program: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

#[cfg(windows)]
fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())
}

#[cfg(windows)]
fn shell(script: String) -> HostCommand {
    let root = system_root();
    let mut env = BTreeMap::new();
    env.insert("SystemRoot".into(), root.clone());
    env.insert("windir".into(), root.clone());
    env.insert("SECRET_TOKEN".into(), ENV_SECRET.to_string());
    HostCommand {
        program: format!(r"{root}\System32\cmd.exe"),
        args: vec!["/d".into(), "/c".into(), script],
        env,
    }
}

#[cfg(not(windows))]
fn shell(script: String) -> HostCommand {
    let mut env = BTreeMap::new();
    env.insert("SECRET_TOKEN".into(), ENV_SECRET.to_string());
    HostCommand {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script],
        env,
    }
}

/// Write `out_lines` copies of [`LINE`] to stdout and `err_lines` to stderr,
/// then exit with `code`.
fn flood(out_lines: usize, err_lines: usize, code: i32) -> HostCommand {
    #[cfg(windows)]
    {
        let mut script = String::new();
        if out_lines > 0 {
            script.push_str(&format!(
                "(for /L %i in (1,1,{out_lines}) do @echo 0123456789)& "
            ));
        }
        if err_lines > 0 {
            script.push_str(&format!(
                "(for /L %i in (1,1,{err_lines}) do @echo 0123456789) 1>&2& "
            ));
        }
        // `rem` swallows the rest of the line, so it goes after `exit`.
        script.push_str(&format!("exit {code}& rem {ARG_SECRET}"));
        shell(script)
    }
    #[cfg(not(windows))]
    {
        shell(format!(
            "i=0; while [ $i -lt {out_lines} ]; do printf '0123456789\\n'; i=$((i+1)); done; \
             i=0; while [ $i -lt {err_lines} ]; do printf '0123456789\\n' >&2; i=$((i+1)); done; \
             : '{ARG_SECRET}'; exit {code}"
        ))
    }
}

/// A child that outlives a short grace period.
fn long_sleeper() -> HostCommand {
    #[cfg(windows)]
    {
        let root = system_root();
        shell(format!(
            r"{root}\System32\PING.EXE -n 30 127.0.0.1 >nul& rem {ARG_SECRET}"
        ))
    }
    #[cfg(not(windows))]
    {
        shell(format!("sleep 30; : '{ARG_SECRET}'"))
    }
}

async fn start(command: &HostCommand) -> ResidentChild {
    ResidentChild::spawn_with_sandbox(
        &command.program,
        &command.args,
        None,
        &command.env,
        &CancellationToken::new(),
        None,
    )
    .await
    .unwrap()
}

async fn bounded(command: &HostCommand, cap: OutputCap) -> BoundedCommandOutput {
    start(command)
        .await
        .collect_output_bounded(GRACE, cap)
        .await
        .unwrap()
}

async fn unbounded(command: &HostCommand) -> CommandOutput {
    start(command).await.collect_output(GRACE).await.unwrap()
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains("hunter2"), "{text}");
}

#[tokio::test]
async fn caps_each_stream_to_an_exact_prefix_independently() {
    let command = flood(500, 300, 0);
    let full = unbounded(&command).await;
    assert_eq!(full.stdout, LINE.repeat(500));
    assert_eq!(full.stderr, LINE.repeat(300));

    let capped = bounded(&command, OutputCap::new(100, 7)).await;
    assert_eq!(capped.output.exit_code, 0);
    assert_eq!(capped.output.stdout.len(), 100);
    assert_eq!(capped.output.stderr.len(), 7);
    assert_eq!(capped.output.stdout, full.stdout[..100]);
    assert_eq!(capped.output.stderr, full.stderr[..7]);
    assert!(capped.stdout_truncated);
    assert!(capped.stderr_truncated);
}

#[tokio::test]
async fn a_stream_within_its_cap_is_not_truncated() {
    let command = flood(40, 40, 0);
    let total = LINE.len() * 40;

    let exact = bounded(&command, OutputCap::new(total, total - 1)).await;
    assert_eq!(exact.output.stdout, LINE.repeat(40));
    assert!(
        !exact.stdout_truncated,
        "output equal to the cap was flagged"
    );
    assert_eq!(exact.output.stderr.len(), total - 1);
    assert!(
        exact.stderr_truncated,
        "one byte over the cap was not flagged"
    );

    let roomy = bounded(&command, OutputCap::both(total * 4)).await;
    assert_eq!(roomy.output.stdout, LINE.repeat(40));
    assert_eq!(roomy.output.stderr, LINE.repeat(40));
    assert!(!roomy.stdout_truncated);
    assert!(!roomy.stderr_truncated);
}

#[tokio::test]
async fn zero_cap_keeps_nothing_and_reports_truncation() {
    let capped = bounded(&flood(5, 5, 0), OutputCap::both(0)).await;
    assert!(capped.output.stdout.is_empty());
    assert!(capped.output.stderr.is_empty());
    assert!(capped.stdout_truncated);
    assert!(capped.stderr_truncated);

    let silent = bounded(&flood(0, 0, 0), OutputCap::both(0)).await;
    assert!(!silent.stdout_truncated);
    assert!(!silent.stderr_truncated);
}

#[tokio::test]
async fn keeps_draining_past_the_cap_so_a_large_writer_exits() {
    // Well past a typical 64 KiB pipe buffer on both streams. If the drain
    // stopped reading at the cap, the child would block and hit the grace.
    let lines = 12_000;
    let capped = bounded(&flood(lines, lines, 3), OutputCap::both(64)).await;
    assert_eq!(capped.output.exit_code, 3);
    assert_eq!(capped.output.stdout, LINE.repeat(lines)[..64]);
    assert_eq!(capped.output.stderr, LINE.repeat(lines)[..64]);
    assert!(capped.stdout_truncated);
    assert!(capped.stderr_truncated);
}

#[tokio::test]
async fn unbounded_cap_matches_collect_output() {
    let command = flood(200, 150, 2);
    let legacy = unbounded(&command).await;
    let bounded = bounded(&command, OutputCap::both(usize::MAX)).await;
    assert_eq!(legacy.exit_code, 2);
    assert_eq!(bounded.output, legacy);
    assert!(!bounded.stdout_truncated);
    assert!(!bounded.stderr_truncated);
}

#[tokio::test]
async fn timeout_is_an_error_without_secrets() {
    let child = start(&long_sleeper()).await;
    let err = child
        .collect_output_bounded(Duration::from_millis(200), OutputCap::both(16))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout, "{}", err.message);
    assert_no_secret(&err.message);
    assert_no_secret(&err.to_string());
}
