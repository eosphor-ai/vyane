//! Acceptance tests for WP-08 — detached background runs.
//!
//! Every test drives the real `vyane` binary via `assert_cmd`, backed by a
//! `wiremock` OpenAI-chat endpoint. No real network, no real CLIs. The detached
//! worker is a re-exec of the same binary, so these exercise the full parent →
//! worker → SQLite task ledger → `task` lifecycle end to end, plus read-only
//! compatibility for pre-SQLite status files.

mod common;
#[cfg(windows)]
#[path = "../../../test-support/gated_cli_build.rs"]
mod gated_cli;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;
#[cfg(target_os = "linux")]
use vyane_core::{HarnessKind, ModelId, Protocol, ProviderId, SessionRecord, SessionStore, Target};
#[cfg(target_os = "linux")]
use vyane_ledger::FsSessionStore;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn vyane() -> Command {
    Command::cargo_bin("vyane").expect("vyane binary")
}

fn config_for(server: &MockServer) -> String {
    format!(
        r#"
        [providers.test]
        base_url = "{}"
        api_key_env = "VYANE_CLI_TEST_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "test-model"

        [profiles.review]
        provider = "test"
        protocol = "openai_chat"
        harness = "none"
        model = "test-model"
        "#,
        server.uri()
    )
}

fn auto_config_for(server: &MockServer) -> String {
    format!(
        r#"
        [providers.test]
        base_url = "{}"
        api_key_env = "VYANE_CLI_TEST_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "cheap-model"

        [profiles.cheap]
        provider = "test"
        protocol = "openai_chat"
        harness = "none"
        model = "cheap-model"
        tier = "economy"
        "#,
        server.uri()
    )
}

fn guarded_auto_config_for(server: &MockServer) -> String {
    format!(
        r#"
        [providers.test]
        base_url = "{}"
        api_key_env = "VYANE_CLI_TEST_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "cheap-model"

        [profiles.cheap]
        provider = "test"
        protocol = "openai_chat"
        harness = "none"
        model = "cheap-model"
        tier = "economy"
        failover = ["frontier"]

        [profiles.cheap.params]
        effort = "low"

        [profiles.frontier]
        provider = "test"
        protocol = "openai_chat"
        harness = "none"
        model = "frontier-model"
        tier = "frontier"
        "#,
        server.uri()
    )
}

#[cfg(any(target_os = "linux", windows))]
fn harness_config() -> String {
    r#"
        [providers.native]
        base_url = "https://unused.invalid"
        auth_style = "x_api_key"
        protocol = "anthropic_messages"
        default_model = "test-model"

        [profiles.builder]
        provider = "native"
        protocol = "anthropic_messages"
        harness = "claude-code"
        model = "test-model"
        "#
    .to_string()
}

#[cfg(target_os = "linux")]
fn write_stubborn_fake_claude(dir: &TempDir) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = dir.path().join("claude");
    fs::write(&bin, "#!/bin/sh\ntrap '' TERM\nwhile :; do sleep 1; done\n")
        .expect("write stubborn fake claude");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
        .expect("make fake claude executable");
    bin
}

#[cfg(target_os = "linux")]
fn write_cancellable_fake_claude(dir: &TempDir) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = dir.path().join("claude");
    fs::write(&bin, "#!/bin/sh\nwhile :; do sleep 1; done\n")
        .expect("write cancellable fake claude");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
        .expect("make fake claude executable");
    bin
}

#[cfg(target_os = "linux")]
fn write_success_fake_claude(dir: &TempDir) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = dir.path().join("claude");
    fs::write(
        &bin,
        concat!(
            "#!/bin/sh\n",
            "set -eu\n",
            ": > received-prompt\n",
            "line=\"\"\n",
            "while IFS= read -r line; do\n",
            "    printf '%s\\n' \"$line\" >> received-prompt\n",
            "done\n",
            "if [ -n \"$line\" ]; then\n",
            "    printf '%s' \"$line\" >> received-prompt\n",
            "fi\n",
            "[ -s received-prompt ] || { printf 'empty prompt on stdin\\n' >&2; exit 42; }\n",
            "printf '%s\\n' inherited > inherited-marker\n",
            "printf '%s\\n' '{\"result\":\"detached pinned\",\"session_id\":\"native-new\"}'\n",
        ),
    )
    .expect("write successful fake claude");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
        .expect("make fake claude executable");
    bin
}

#[cfg(target_os = "linux")]
struct DetachedHarnessProcesses {
    id: String,
    path: String,
    sidecar: std::path::PathBuf,
    worker_pid: i32,
    worker_pgid: i32,
    harness_pid: i32,
    harness_pgid: i32,
}

/// Start a real detached worker around a TERM-ignoring fake Claude CLI and wait
/// until both independently controlled process groups are durably observable.
#[cfg(target_os = "linux")]
async fn spawn_stubborn_detached_harness(
    config_dir: &TempDir,
    data_dir: &TempDir,
    bin_dir: &TempDir,
    task: &str,
) -> DetachedHarnessProcesses {
    write_stubborn_fake_claude(bin_dir);
    let config = write_config(config_dir, &harness_config());
    let path = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = vyane()
        .env("PATH", &path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args(["dispatch", task, "--target", "builder", "--detach"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    let sidecar = data_dir
        .path()
        .join("tasks")
        .join(&id)
        .join("harness-controller.json");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let status = task_status_json(data_dir.path(), &id);
        let controller = fs::read(&sidecar)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        if let (Some(status), Some(controller)) = (status, controller)
            && status["state"] == "running"
        {
            let values = (
                status["controller"]["pid"].as_i64(),
                status["controller"]["pgid"].as_i64(),
                controller["pid"].as_i64(),
                controller["pgid"].as_i64(),
            );
            if let (Some(worker_pid), Some(worker_pgid), Some(harness_pid), Some(harness_pgid)) =
                values
            {
                let processes = DetachedHarnessProcesses {
                    id,
                    path,
                    sidecar,
                    worker_pid: worker_pid as i32,
                    worker_pgid: worker_pgid as i32,
                    harness_pid: harness_pid as i32,
                    harness_pgid: harness_pgid as i32,
                };
                assert_ne!(
                    processes.worker_pgid, processes.harness_pgid,
                    "harness must own a distinct group"
                );
                return processes;
            }
        }
        assert!(
            Instant::now() < deadline,
            "worker never published both outer and nested controllers"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn write_config(dir: &TempDir, text: &str) -> std::path::PathBuf {
    let path = dir.path().join("config.toml");
    fs::write(&path, text).expect("write config");
    path
}

/// Assert the `tasks/` directory was never created, or is empty — no run dir
/// leaked. Used by the exit-2 input-validation tests (config error, bad label):
/// invalid input must be rejected before anything is spawned.
fn assert_no_task_dir(data_dir: &Path) {
    let tasks = data_dir.join("tasks");
    let empty = match fs::read_dir(&tasks) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => true, // not created at all
    };
    assert!(empty, "a task dir was created despite invalid input");
    assert!(
        !data_dir.join("tasks.sqlite3").exists(),
        "task metadata database was created despite invalid input"
    );
}

/// New detached submissions may persist lifecycle artifacts, but never the
/// private request or any of its canaries inside their task directory.
#[cfg(unix)]
fn assert_private_request_absent(data_dir: &Path, id: &str, canaries: &[&str]) {
    let task_dir = data_dir.join("tasks").join(id);
    assert!(task_dir.is_dir(), "missing task directory for {id}");
    assert!(
        !task_dir.join("job.json").exists(),
        "new detached submissions must not persist job.json"
    );
    assert!(
        !task_dir.join("status.json").exists(),
        "new detached submissions must not maintain a second metadata ledger"
    );

    let mut pending = vec![task_dir];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).expect("scan task directory") {
            let entry = entry.expect("task directory entry");
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let contents = fs::read(&path).expect("read task artifact for privacy scan");
            let contents = String::from_utf8_lossy(&contents);
            for canary in canaries {
                assert!(
                    !contents.contains(canary),
                    "private canary leaked into {}",
                    path.display()
                );
            }
        }
    }
}

#[cfg(unix)]
fn assert_task_database_excludes(data_dir: &Path, canaries: &[&str]) {
    for suffix in ["", "-wal", "-shm"] {
        let path = data_dir.join(format!("tasks.sqlite3{suffix}"));
        let Ok(contents) = fs::read(&path) else {
            continue;
        };
        let contents = String::from_utf8_lossy(&contents);
        for canary in canaries {
            assert!(
                !contents.contains(canary),
                "private canary leaked into {}",
                path.display()
            );
        }
    }
}

/// On Linux, directly prove the worker command line and inherited environment
/// contain only transport-neutral metadata, not fields from the private job.
#[cfg(target_os = "linux")]
fn assert_process_metadata_excludes(pid: i32, canaries: &[&str]) {
    for name in ["cmdline", "environ"] {
        let path = format!("/proc/{pid}/{name}");
        let contents = fs::read(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let contents = String::from_utf8_lossy(&contents);
        for canary in canaries {
            assert!(
                !contents.contains(canary),
                "private canary leaked into worker {name}"
            );
        }
    }
}

/// Mount an OpenAI chat mock returning `answer` after `delay`.
async fn mock_openai_delayed(server: &MockServer, answer: &str, delay: Duration) {
    let template = ResponseTemplate::new(200)
        .set_delay(delay)
        .set_body_json(json!({
            "id": "chatcmpl-test",
            "model": "test-model",
            "choices": [{
                "message": { "role": "assistant", "content": answer },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 3, "completion_tokens": 2 }
        }));
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(template)
        .mount(server)
        .await;
}

fn ledger_records(data_dir: &Path) -> Vec<Value> {
    let ledger = data_dir.join("ledger.jsonl");
    let text = fs::read_to_string(ledger).expect("ledger file");
    text.lines()
        .map(|line| serde_json::from_str(line).expect("run record json"))
        .collect()
}

/// The run of a worker that was lost mid-run is on the ledger exactly once,
/// as `interrupted` with reason `worker_lost`, without task text or paths,
/// and `history` shows it. Further status reads, lists and cancels add
/// nothing.
#[cfg(any(windows, target_os = "linux"))]
fn assert_one_lost_worker_run(data_dir: &Path, id: &str) {
    for args in [
        vec!["task", "status", id],
        vec!["task", "list"],
        vec!["task", "cancel", id],
    ] {
        let _ = vyane()
            .env("VYANE_DATA_DIR", data_dir)
            .args(&args)
            .timeout(Duration::from_secs(90))
            .output();
    }
    let records = ledger_records(data_dir);
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["status"], "interrupted");
    assert_eq!(record["error"], "worker_lost");
    assert_eq!(record["owner"], "local");
    assert_eq!(record["target"]["provider"], "native");
    assert!(
        record["task_digest"]
            .as_str()
            .is_some_and(|digest| !digest.is_empty())
    );
    for absent in ["task_preview", "workdir"] {
        assert!(record.get(absent).is_none(), "{absent} in {record}");
    }
    assert!(
        !data_dir
            .join("tasks")
            .join(id)
            .join("run-plan.json")
            .exists(),
        "the accounted run plan was kept"
    );
    let history = vyane()
        .env("VYANE_DATA_DIR", data_dir)
        .args(["history", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let history: Value = serde_json::from_slice(&history).expect("history json");
    let rows = history.as_array().expect("history array");
    assert_eq!(rows.len(), 1, "{history}");
    assert_eq!(rows[0]["run_id"], record["run_id"]);
    assert_eq!(rows[0]["status"], "interrupted");
    let filtered = vyane()
        .env("VYANE_DATA_DIR", data_dir)
        .args(["history", "--status", "interrupted", "--json"])
        .assert()
        .success();
    let filtered: Value =
        serde_json::from_slice(&filtered.get_output().stdout).expect("filtered history json");
    assert_eq!(filtered, history);
}

/// Read `task status --json` for `id`, returning the parsed JSON. Returns
/// `None` when the task is not yet observable or the command produced no JSON.
fn task_status_json(data_dir: &Path, id: &str) -> Option<Value> {
    let out = vyane()
        .env("VYANE_DATA_DIR", data_dir)
        .args(["task", "status", id, "--json"])
        .assert()
        .get_output()
        .stdout
        .clone();
    if out.is_empty() {
        return None;
    }
    serde_json::from_slice(&out).ok()
}

/// Poll `task status --json` until its canonical state is terminal or
/// `budget` elapses. Returns the final parsed status. Panics on timeout so a
/// hung worker fails loudly rather than silently. Handles the race where the
/// status file does not exist yet by treating it as `running`.
fn poll_until_terminal(data_dir: &Path, id: &str, budget: Duration) -> Value {
    let deadline = Instant::now() + budget;
    let mut last_state = "(no status file yet)".to_string();
    loop {
        if let Some(status) = task_status_json(data_dir, id) {
            let state = status["state"].as_str().unwrap_or("").to_string();
            if !matches!(state.as_str(), "queued" | "running" | "cancelling") {
                return status;
            }
            last_state = state;
        }
        // No status file yet or still running — wait and retry.
        if Instant::now() >= deadline {
            panic!("run {id} did not finish within {budget:?}; last state = {last_state}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Poll a predicate over the public task-status JSON until true or timeout.
#[cfg(unix)]
fn poll_status_file<F: Fn(&Value) -> bool>(
    data_dir: &Path,
    id: &str,
    budget: Duration,
    pred: F,
) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if task_status_json(data_dir, id).as_ref().is_some_and(&pred) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Acceptance #1: `--detach` returns fast with an id while a slow target is
/// still running; polling `task status` goes running → success; `output.txt`
/// matches the answer; the ledger records the run.
// Detached long-delay MockServer fixtures need independent Tokio workers so
// the delayed target stays schedulable while the parent CLI returns/cancels.
// Requires Unix detached process/session identity and group control.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_returns_fast_then_completes_success() {
    let server = MockServer::start().await;
    // A long target delay so the run is *guaranteed* still in flight when the
    // parent returns, regardless of worker-spawn latency under a loaded CI.
    // This is the whole point of `--detach`: the parent hands the run off and
    // exits while the dispatch keeps going.
    const TARGET_DELAY: Duration = Duration::from_secs(10);
    mock_openai_delayed(&server, "detached answer", TARGET_DELAY).await;

    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    const TASK_CANARY: &str = "WP39-TASK-PRIVACY-CANARY";
    const SYSTEM_CANARY: &str = "WP39-SYSTEM-PRIVACY-CANARY";
    const LABEL_CANARY: &str = "WP39-LABEL-PRIVACY-CANARY";
    const SESSION_CANARY: &str = "WP39-SESSION-PRIVACY-CANARY";
    const CONFIG_CANARY: &str = "WP39-CONFIG-PATH-PRIVACY-CANARY";
    let canaries = [
        TASK_CANARY,
        SYSTEM_CANARY,
        LABEL_CANARY,
        SESSION_CANARY,
        CONFIG_CANARY,
    ];
    let config = config_dir.path().join(format!("{CONFIG_CANARY}.toml"));
    fs::write(&config, config_for(&server)).expect("write canary config");

    let started = Instant::now();
    let out = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            TASK_CANARY,
            "--target",
            "review",
            "--system",
            SYSTEM_CANARY,
            "--label",
            &format!("privacy={LABEL_CANARY}"),
            "--session",
            SESSION_CANARY,
            "--detach",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let elapsed = started.elapsed();

    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    assert!(!id.is_empty(), "expected a run id on stdout");

    // The parent returned an id without blocking on the dispatch. Proven
    // structurally (timing-robust): the run is observably still `running` right
    // after the parent returns — a parent that wrongly waited for completion
    // could not return until the target answered (>= TARGET_DELAY), by which
    // point the status would already be terminal. The wall-clock ceiling below
    // is only a coarse hang-guard (measuring subprocess spawn under parallel
    // `cargo test` is inherently noisy), not the invariant itself.
    assert!(
        elapsed < TARGET_DELAY,
        "--detach did not return before the target could answer ({elapsed:?}); it likely blocked"
    );

    // Primary invariant: the handed-off run is genuinely in flight (the target
    // is still sleeping). A brief window absorbs the race with the worker's
    // first status write; TARGET_DELAY (10s) dwarfs any spawn latency, so this
    // is deterministic in practice.
    let saw_running = poll_status_file(data_dir.path(), &id, Duration::from_secs(5), |v| {
        v["state"] == "running"
    });
    assert!(
        saw_running,
        "worker never reported running while the target was still delayed"
    );
    #[cfg(target_os = "linux")]
    {
        let running_status = task_status_json(data_dir.path(), &id).expect("running status");
        assert_process_metadata_excludes(
            running_status["controller"]["pid"]
                .as_i64()
                .expect("worker pid") as i32,
            &canaries,
        );
    }

    // Poll to completion (well past TARGET_DELAY).
    let final_status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(30));
    assert_eq!(final_status["state"], "succeeded");
    // The task id names the durable metadata row; the kernel mints its own
    // ledger run_id, which the task links via `ledger_run_id`.
    assert_eq!(final_status["id"], id.as_str());
    let ledger_run_id = final_status["ledger_run_id"]
        .as_str()
        .expect("ledger_run_id set on success")
        .to_string();

    // output.txt matches the answer.
    let output = vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", &id, "--output"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let output = String::from_utf8(output).expect("utf8 output");
    assert_eq!(output.trim(), "detached answer");

    // Ledger contains exactly this run, keyed by the kernel's run_id, which the
    // status file points at.
    let records = ledger_records(data_dir.path());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["status"], "success");
    assert_eq!(records[0]["run_id"], ledger_run_id.as_str());
    assert_private_request_absent(data_dir.path(), &id, &canaries);
    assert_task_database_excludes(data_dir.path(), &canaries);
}

// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_auto_route_freezes_profile_effort_and_labels() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "auto detached", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &auto_config_for(&server));

    let output = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "hello", "--target", "auto", "--detach"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(output)
        .expect("utf8 id")
        .trim()
        .to_string();
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");

    assert!(
        !data_dir
            .path()
            .join("tasks")
            .join(&id)
            .join("job.json")
            .exists(),
        "auto detach must also use the private stdin envelope"
    );

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).expect("request json");
    assert_eq!(body["model"], "cheap-model");
    assert_eq!(body["reasoning_effort"], "low");

    let records = ledger_records(data_dir.path());
    assert_eq!(records[0]["labels"]["routing.profile"], "cheap");
    assert_eq!(records[0]["labels"]["routing.effort"], "low");
}

/// `--effort` survives the hand-off: a named target's worker applies the frozen
/// level before comparing the parent's target snapshot, and an `auto` route
/// replays it from the recorded routing labels.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_dispatch_carries_the_request_effort() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "effort detached", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(
        &config_dir,
        &format!(
            "{}\n        [profiles.cheap.params]\n        effort = \"low\"\n",
            auto_config_for(&server)
        ),
    );

    for (target, effort) in [("cheap", "high"), ("auto", "xhigh")] {
        let output = vyane()
            .env("VYANE_CLI_TEST_KEY", "sk-test")
            .env("VYANE_DATA_DIR", data_dir.path())
            .arg("--config")
            .arg(&config)
            .args([
                "dispatch", "hello", "--target", target, "--effort", effort, "--detach",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let id = String::from_utf8(output)
            .expect("utf8 id")
            .trim()
            .to_string();
        let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
        assert_eq!(status["state"], "succeeded", "{target}: {status}");
    }

    let requests = server.received_requests().await.expect("received requests");
    let efforts = requests
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).expect("request json");
            body["reasoning_effort"].clone()
        })
        .collect::<Vec<_>>();
    assert_eq!(efforts, [json!("high"), json!("xhigh")]);

    let records = ledger_records(data_dir.path());
    assert_eq!(records.len(), 2);
    assert!(records[0]["labels"].get("routing.effort").is_none());
    assert_eq!(records[1]["labels"]["routing.effort"], "xhigh");
    // The level the leg actually ran with is recorded for both routes.
    assert_eq!(records[0]["labels"]["routing.applied_effort"], "high");
    assert_eq!(records[1]["labels"]["routing.applied_effort"], "xhigh");
}

/// `--detach` with the task on standard input: the submitter reads it, freezes
/// it into the private request envelope, and the worker runs that exact text
/// against the target the `--provider`/`--model` spelling resolved to. The
/// worker never reads the submitter's standard input, so the submitter returns
/// and the task text stays out of the task directory and metadata database.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_reads_stdin_task_in_the_submitter() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "stdin detached", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));
    const TASK_CANARY: &str = "DETACH-STDIN-TASK-CANARY-90b3";

    let output = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .env_remove("VYANE_RULES_MANIFEST")
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "-p", "test", "-m", "test-model", "--detach"])
        .write_stdin(format!("{TASK_CANARY}\n"))
        .timeout(Duration::from_secs(30))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(output)
        .expect("utf8 id")
        .trim()
        .to_string();
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let body = String::from_utf8_lossy(&requests[0].body);
    assert!(
        body.contains(TASK_CANARY),
        "worker did not run the stdin task"
    );
    let body: Value = serde_json::from_slice(&requests[0].body).expect("request json");
    assert_eq!(body["model"], "test-model");

    let records = ledger_records(data_dir.path());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["target"]["provider"], "test");
    assert_eq!(records[0]["target"]["model"], "test-model");
    #[cfg(unix)]
    {
        assert_private_request_absent(data_dir.path(), &id, &[TASK_CANARY]);
        assert_task_database_excludes(data_dir.path(), &[TASK_CANARY]);
    }

    // Empty standard input is refused in the submitter before any task row.
    let empty_data_dir = common::private_tempdir();
    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", empty_data_dir.path())
        .env_remove("VYANE_RULES_MANIFEST")
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "--target", "review", "--detach", "-"])
        .write_stdin("")
        .timeout(Duration::from_secs(30))
        .assert()
        .code(2)
        .stderr(predicate::str::contains("is empty"));
    assert_no_task_dir(empty_data_dir.path());
}

// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_no_frontier_replays_parent_failover_filter() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "guarded detached", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &guarded_auto_config_for(&server));

    let output = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "hello",
            "--target",
            "auto",
            "--no-frontier",
            "--detach",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(output)
        .expect("utf8 id")
        .trim()
        .to_string();
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");

    assert!(
        !data_dir
            .path()
            .join("tasks")
            .join(&id)
            .join("job.json")
            .exists(),
        "guarded auto detach must not persist its route snapshot"
    );

    let requests = server.received_requests().await.expect("received requests");
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).expect("request json");
    assert_eq!(body["model"], "cheap-model");

    let records = ledger_records(data_dir.path());
    assert_eq!(records[0]["labels"]["routing.allow_frontier"], "false");
}

/// Acceptance #2: a config error with `--detach` exits 2 and creates no task
/// dir (validation happens before anything is spawned).
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_config_error_exits_two_and_creates_no_task_dir() {
    let server = MockServer::start().await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "hello",
            "--target",
            "no-such-profile",
            "--detach",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("config error"));

    assert_no_task_dir(data_dir.path());
}

/// Acceptance #2b: an invalid `--label` (no `key=value`) with `--detach` is
/// rejected in the PARENT — exits 2, exactly like a config error, and creates
/// no task dir. The reviewer's repro: `--label bad`. This proves the full
/// TaskSpec (label parsing included) is validated before anything is spawned,
/// not deferred into a worker that would leave a stray task dir behind.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_bad_label_exits_two_and_creates_no_task_dir() {
    let server = MockServer::start().await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch", "hello", "--target",
            "review", // a VALID target, so only the label is wrong
            "--label", "bad", // no '=', must be rejected
            "--detach",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("config error"))
        .stderr(predicate::str::contains("key=value"));

    assert_no_task_dir(data_dir.path());
}

/// Capability admission is also a parent-side detached preflight: a chat-only
/// target cannot accept filesystem mutation, and rejection leaves both the
/// task database and worker population at zero.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detached_direct_http_write_is_rejected_before_task_or_process() {
    let server = MockServer::start().await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let workdir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));
    let expected_reason = if cfg!(target_os = "linux") {
        "local_editing_unavailable"
    } else {
        "workdir_pinning_unavailable"
    };

    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "edit",
            "--target",
            "review",
            "--sandbox",
            "write",
            "--workdir",
        ])
        .arg(workdir.path())
        .arg("--detach")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("config error"))
        .stderr(predicate::str::contains(expected_reason));

    assert_no_task_dir(data_dir.path());
    assert!(
        server
            .received_requests()
            .await
            .expect("received requests")
            .is_empty(),
        "preflight must not issue HTTP"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn detached_legacy_native_resume_is_rejected_before_task_or_process() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &harness_config());
    let now = chrono::Utc::now();
    let record = SessionRecord {
        session_id: "legacy-native".into(),
        owner: "local".into(),
        target: Target {
            provider: ProviderId::new("native"),
            protocol: Protocol::AnthropicMessages,
            harness: Some(HarnessKind::ClaudeCode),
            model: ModelId::new("test-model"),
        },
        native_session_id: Some("native-old".into()),
        transcript: Vec::new(),
        created_at: now,
        updated_at: now,
        run_count: 1,
    };
    FsSessionStore::new(data_dir.path().join("sessions"))
        .save("local", &record)
        .await
        .expect("seed legacy native session");

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "edit",
            "--target",
            "builder",
            "--session",
            "legacy-native",
        ])
        .arg("--detach")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("NativeSessionDomain"));

    assert_no_task_dir(data_dir.path());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn detached_write_transfers_parent_pin_through_worker_to_harness() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let workdir = common::private_tempdir();
    write_success_fake_claude(&bin_dir);
    let config = write_config(&config_dir, &harness_config());
    let path = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let output = vyane()
        .env("PATH", path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "edit",
            "--target",
            "builder",
            "--sandbox",
            "write",
            "--workdir",
        ])
        .arg(workdir.path())
        .arg("--detach")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(output)
        .expect("detached id is utf8")
        .trim()
        .to_string();
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");
    assert_eq!(
        fs::read_to_string(workdir.path().join("inherited-marker"))
            .expect("fake harness wrote through inherited pin")
            .trim(),
        "inherited"
    );
    assert_eq!(
        fs::read_to_string(workdir.path().join("received-prompt"))
            .expect("fake harness captured prompt from gated stdin"),
        "edit"
    );
}

/// A corrupt, non-empty stdin envelope must never fall back to legacy
/// `job.json`. The worker records a terminal error and exits nonzero instead of
/// leaving a `running`, `died`, or status-less task behind.
#[tokio::test]
async fn corrupt_stdin_envelope_finalizes_error_not_running() {
    let data_dir = common::private_tempdir();
    let id = "0198c0de-0000-7000-8000-0000000badj0";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");

    // Invoke the hidden worker exactly as the parent does: id in argv and the
    // one-shot request on a pipe that closes at EOF.
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["__worker", id])
        .write_stdin("{ this is not valid envelope json ")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("worker error"))
        .stderr(predicate::str::contains("parse worker stdin envelope"));

    // status.json exists and is terminal `error` — not left `running`, and (a
    // status file DOES exist so) not read as `stale` either.
    let status_path = task_dir.join("status.json");
    let status: Value = serde_json::from_str(
        &fs::read_to_string(&status_path).expect("worker must have written status.json"),
    )
    .expect("parse status.json");
    assert_eq!(
        status["state"], "error",
        "a worker setup failure must finalize as error, not running/died"
    );
    assert!(
        !status["error"].as_str().unwrap_or("").is_empty(),
        "the error status must carry a message"
    );

    // And `task status` reports it as error with exit 1 (unhappy terminal).
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", id])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("error"));
    assert!(
        !task_dir.join("job.json").exists(),
        "corrupt stdin handling must not materialize a request file"
    );
}

// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_job_reader_preserves_target_snapshot_drift_check() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "must not execute", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));
    let id = "0198c0de-0000-7000-8000-0000000dr1f7";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");

    // The config resolves `test-model`, while the parent-approved snapshot
    // records `model-before-edit`. This deterministically models a profile edit
    // between detached submission and worker startup.
    let job = json!({
        "run_id": id,
        "task": "do not run after drift",
        "target": "review",
        "sandbox": "read-only",
        "target_snapshot": [{
            "target": {
                "provider": "test",
                "protocol": "openai_chat",
                "harness": null,
                "model": "model-before-edit"
            },
            "transport": "direct_http",
            "params": {}
        }]
    });
    fs::write(
        task_dir.join("job.json"),
        serde_json::to_vec_pretty(&job).expect("serialize job"),
    )
    .expect("write job");

    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args(["__worker", id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "target configuration changed after submission",
        ));

    let status: Value =
        serde_json::from_slice(&fs::read(task_dir.join("status.json")).expect("terminal status"))
            .expect("status json");
    assert_eq!(status["state"], "error");
    assert!(
        status["error"]
            .as_str()
            .unwrap_or_default()
            .contains("target configuration changed after submission")
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("request log")
            .is_empty(),
        "drifted target must be rejected before any provider request"
    );
}

/// Empty stdin is the explicit migration fallback for task directories written
/// by old parents. A valid legacy job must still run to completion and remain
/// readable after the stdin-envelope transport ships.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_job_json_still_executes_with_empty_stdin() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "legacy answer", Duration::ZERO).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));
    let id = "0198c0de-0000-7000-8000-00000001e9ac";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");
    let job = json!({
        "run_id": id,
        "task": "execute old task",
        "target": "review",
        "sandbox": "read-only"
    });
    fs::write(
        task_dir.join("job.json"),
        serde_json::to_vec_pretty(&job).expect("serialize legacy job"),
    )
    .expect("write legacy job");

    vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args(["__worker", id])
        .write_stdin(Vec::<u8>::new())
        .assert()
        .success();

    let status: Value =
        serde_json::from_slice(&fs::read(task_dir.join("status.json")).expect("terminal status"))
            .expect("status json");
    assert_eq!(status["state"], "success");
    assert_eq!(
        fs::read_to_string(task_dir.join("output.txt"))
            .expect("legacy output")
            .trim(),
        "legacy answer"
    );
    assert!(
        task_dir.join("job.json").exists(),
        "compatibility reads must not delete the legacy job"
    );
}

/// Acceptance #4b: a task dir with `job.json` but NO `status.json` (the worker
/// never published status — a spawn likely failed) must be VISIBLE: `task list`
/// shows it as `stale`, and `task status <id>` exits nonzero explaining that
/// the worker never wrote status.
#[tokio::test]
async fn job_without_status_shows_stale_and_explains() {
    let data_dir = common::private_tempdir();
    let id = "0198c0de-0000-7000-8000-00000000513e";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");
    // A well-formed job.json but deliberately NO status.json — models a worker
    // that never came up.
    let job = json!({
        "run_id": id,
        "task": "never ran",
        "target": "review",
        "sandbox": "read-only"
    });
    fs::write(
        task_dir.join("job.json"),
        serde_json::to_string_pretty(&job).expect("serialize job"),
    )
    .expect("write job.json");

    // `task list` shows it as stale.
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stale"))
        .stdout(predicate::str::contains(id));

    // `task list --json` reports state stale for that id.
    let out = vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let rows: Value = serde_json::from_slice(&out).expect("task list json");
    let row = rows
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["id"] == id)
        .expect("stale row present");
    assert_eq!(row["state"], "stale");

    // `task status <id>` exits nonzero and explains the worker never wrote
    // status (points at the log for triage).
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("stale"))
        .stderr(predicate::str::contains("worker never wrote status"));
}

/// New parents create the task directory and log before spawning/handing off.
/// If status publication never happens, that request remains discoverable even
/// though the private request was never written as job.json.
#[tokio::test]
async fn new_scaffold_without_status_or_job_shows_stale_and_explains() {
    let data_dir = common::private_tempdir();
    let id = "0198c0de-0000-7000-8000-00000000571d";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");
    fs::write(task_dir.join("task.log"), []).expect("create empty worker log");
    assert!(!task_dir.join("job.json").exists());
    assert!(!task_dir.join("status.json").exists());

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains(id))
        .stdout(predicate::str::contains("stale"));

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("stale"))
        .stderr(predicate::str::contains("stdin handoff"));
}

/// Acceptance #3: `task cancel` on a long-running detached run leaves
/// `status.json` == cancelled, kills the process group, and the ledger has the
/// cancelled RunRecord.
// Detached long-delay MockServer fixtures need independent Tokio workers so
// the delayed target stays schedulable while the parent CLI returns/cancels.
// Requires Unix detached process/session identity and group control.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_finalizes_cancelled_and_kills_group() {
    let server = MockServer::start().await;
    // Long delay so the run is comfortably still in-flight when we cancel.
    mock_openai_delayed(&server, "never delivered", Duration::from_secs(30)).await;

    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    let out = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "cancel me", "--target", "review", "--detach"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    assert!(
        !data_dir
            .path()
            .join("tasks")
            .join(&id)
            .join("job.json")
            .exists(),
        "cancel-capable detached tasks must not persist job.json"
    );

    // Wait until the worker is actually running (has written its pid). A
    // generous budget absorbs worker-spawn latency under parallel `cargo test`;
    // the 30s target delay means the run is nowhere near finishing meanwhile.
    let running = poll_status_file(data_dir.path(), &id, Duration::from_secs(15), |v| {
        v["state"] == "running" && v["controller"]["pid"].as_i64().unwrap_or(0) > 0
    });
    assert!(running, "worker never reached running with a pid");
    let running_status =
        task_status_json(data_dir.path(), &id).expect("status exists (already confirmed running)");
    let pid = running_status["controller"]["pid"].as_i64().expect("pid") as i32;
    // The worker's own process group (setsid → pgid == worker pid). `task
    // cancel` group-signals THIS pgid; we assert the whole group is gone after.
    let pgid = running_status["controller"]["pgid"].as_i64().expect("pgid") as i32;
    assert!(pgid > 0, "worker must record a real pgid");

    // Cancel — SIGTERM group, wait for finalize; the worker's SIGTERM handler
    // cancels the kernel so the run records `cancelled` and finalizes. This
    // call did the cancelling, so it must not say the task was "already"
    // cancelled.
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &id])
        .assert()
        .success()
        .stdout(format!("{id} cancelled\n"));

    // Durable task metadata is cancelled.
    let status = task_status_json(data_dir.path(), &id).expect("status exists after cancel");
    assert_eq!(status["state"], "cancelled");
    let ledger_run_id = status["ledger_run_id"]
        .as_str()
        .expect("ledger_run_id set after cancel finalize")
        .to_string();

    // Process group is dead: the worker pid is gone. `task cancel` already
    // waited out its SIGTERM grace + finalize window before returning, so the
    // worker should be exiting; allow extra headroom for the OS to reap it.
    let dead = wait_pid_dead(pid, Duration::from_secs(8));
    assert!(dead, "worker pid {pid} still alive after cancel");

    // Group-kill proof for the outer detached worker group. Nested CLI harness
    // groups have their own explicit controller and are covered separately.
    let group_empty = wait_group_empty(pgid, Duration::from_secs(8));
    assert!(
        group_empty,
        "process group {pgid} still has live members after cancel"
    );

    // Ledger has the cancelled RunRecord (keyed by the kernel's run_id).
    let records = ledger_records(data_dir.path());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["status"], "cancelled");
    assert_eq!(records[0]["run_id"], ledger_run_id.as_str());

    // Only a later call finds the task already terminal.
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &id])
        .assert()
        .success()
        .stdout(format!("{id} already cancelled\n"));
}

/// Exact Linux boot-id/start-ticks identity is authoritative and must not
/// depend on `ps` being present in PATH. Cancellation remains safe and usable
/// even when no external process-inspection command can be executed.
#[cfg(target_os = "linux")]
// Detached long-delay MockServer fixtures need independent Tokio workers so
// the delayed target stays schedulable while the parent CLI returns/cancels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fingerprint_cancel_does_not_depend_on_ps_or_path() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "never delivered", Duration::from_secs(30)).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let empty_path = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    let out = vyane()
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "retry cancellation",
            "--target",
            "review",
            "--detach",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    assert!(poll_status_file(
        data_dir.path(),
        &id,
        Duration::from_secs(15),
        |value| value["state"] == "running"
    ));

    vyane()
        .env("PATH", empty_path.path())
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("cancelled"));
    assert_eq!(
        task_status_json(data_dir.path(), &id)
            .expect("terminal task remains observable after fingerprint cancellation")["state"],
        "cancelled"
    );
}

/// Graceful cancellation signals only the outer worker. Its armed handler
/// cancels the harness token, so the harness reports Cancelled rather than
/// racing a direct nested TERM exit into HarnessFailed.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn graceful_nested_harness_cancel_is_classified_cancelled() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    write_cancellable_fake_claude(&bin_dir);
    let config = write_config(&config_dir, &harness_config());
    let path = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let out = vyane()
        .env("PATH", &path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "cancel harness gracefully",
            "--target",
            "builder",
            "--detach",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    let sidecar = data_dir
        .path()
        .join("tasks")
        .join(&id)
        .join("harness-controller.json");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !sidecar.exists() {
        assert!(
            Instant::now() < deadline,
            "nested harness controller was never published"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    vyane()
        .env("PATH", &path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &id])
        .assert()
        .success()
        .stdout(predicate::str::contains("cancelled"));
    let final_status = task_status_json(data_dir.path(), &id).expect("terminal durable status");
    assert_eq!(final_status["state"], "cancelled");
    assert_eq!(final_status["failure_code"], "cancelled");
    assert!(!sidecar.exists());
}

/// A detached worker and its CLI harness deliberately own separate process
/// groups. Even if the worker event loop is stopped and cannot forward its
/// cancellation token, the private nested-controller sidecar lets a separate
/// `task cancel` invocation verify and kill both groups without PID guessing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn forced_cancel_kills_stubborn_nested_harness_when_worker_is_stopped() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let processes =
        spawn_stubborn_detached_harness(&config_dir, &data_dir, &bin_dir, "run stubborn harness")
            .await;
    let original_plan = fs::read(processes.sidecar.with_file_name("run-plan.json"));

    unix_signal_pid(processes.worker_pid, 19); // SIGSTOP: block token forwarding.
    assert!(unix_pid_alive(processes.worker_pid));
    assert!(unix_pid_alive(processes.harness_pid));

    vyane()
        .env("PATH", &processes.path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &processes.id])
        .timeout(Duration::from_secs(40))
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "kill delivered; worker did not settle metadata",
        ));

    assert!(
        wait_group_empty(processes.harness_pgid, Duration::from_secs(8)),
        "nested harness group {} survived forced cancellation",
        processes.harness_pgid
    );
    assert!(
        wait_group_empty(processes.worker_pgid, Duration::from_secs(8)),
        "outer worker group {} survived forced cancellation",
        processes.worker_pgid
    );
    assert!(
        wait_pid_dead(processes.harness_pid, Duration::from_secs(8)),
        "nested harness leader {} survived forced cancellation",
        processes.harness_pid
    );
    assert!(
        !processes.sidecar.exists(),
        "dead nested controller sidecar was not cleared"
    );
    let original_plan: Value =
        serde_json::from_slice(&original_plan.expect("run plan before cancellation"))
            .expect("run plan JSON");
    let run_id = original_plan["run_id"].as_str().expect("planned run ID");

    // Read storage directly before any status/list/cancel invocation: a CLI
    // reconciliation read could otherwise hide an unaccounted cancellation.
    assert!(
        data_dir.path().join("ledger.jsonl").is_file(),
        "forced cancellation must write the planned run receipt before task status"
    );
    let initial_records = ledger_records(data_dir.path());
    assert_eq!(initial_records.len(), 1);
    assert_eq!(initial_records[0]["run_id"], run_id);
    assert_eq!(initial_records[0]["status"], "interrupted");
    assert_eq!(initial_records[0]["error"], "worker_lost");

    let final_status =
        task_status_json(data_dir.path(), &processes.id).expect("terminal durable status");
    assert_eq!(final_status["state"], "interrupted");
    assert_eq!(final_status["ledger_run_id"], run_id);
    assert_eq!(final_status["failure_code"], "worker_lost");

    // Reconcile repeatedly and verify history still exposes the one row.
    assert_one_lost_worker_run(data_dir.path(), &processes.id);
    assert_eq!(ledger_records(data_dir.path()), initial_records);
}

/// SIGKILL bypasses the worker's reporter Drop path. A direct cancel must use
/// the still-private nested sidecar before terminalizing the durable row.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancel_after_worker_sigkill_cleans_orphaned_nested_harness() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let processes =
        spawn_stubborn_detached_harness(&config_dir, &data_dir, &bin_dir, "crash outer worker")
            .await;

    unix_signal_pid(processes.worker_pid, 9);
    // Production cancel uses `pid_alive()` → `kill(pid, 0)`. A Linux zombie
    // still answers that probe, so this wait must see ESRCH (not `/proc` state
    // `Z`) before `task cancel` can take the `worker process is gone` path.
    // The 20s budget is only for a loaded host whose init reap lags.
    assert!(
        wait_pid_dead(processes.worker_pid, Duration::from_secs(20)),
        "outer worker {} was not reaped after SIGKILL",
        processes.worker_pid
    );
    assert!(
        !unix_pid_alive(processes.worker_pid),
        "outer worker {} still answers kill(0); cancel needs ESRCH, not a zombie",
        processes.worker_pid
    );
    assert!(
        unix_pid_alive(processes.harness_pid),
        "nested harness should survive the outer SIGKILL until explicit cleanup"
    );

    vyane()
        .env("PATH", &processes.path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &processes.id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("worker process is gone"));

    assert!(
        wait_group_empty(processes.harness_pgid, Duration::from_secs(20)),
        "nested harness group {} survived outer-dead cancellation",
        processes.harness_pgid
    );
    assert!(!processes.sidecar.exists());
    let final_status =
        task_status_json(data_dir.path(), &processes.id).expect("terminal durable status");
    assert_eq!(final_status["state"], "interrupted");
    assert_eq!(final_status["failure_code"], "worker_lost");
    assert_one_lost_worker_run(data_dir.path(), &processes.id);
}

/// Status/list are non-signalling reads. When the outer worker is dead but its
/// exact nested sidecar remains live, reconciliation must preserve a
/// controllable row so a later explicit cancel can clean the orphan.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn status_after_worker_sigkill_preserves_nested_cleanup_entrypoint() {
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let processes = spawn_stubborn_detached_harness(
        &config_dir,
        &data_dir,
        &bin_dir,
        "observe crashed outer worker",
    )
    .await;

    unix_signal_pid(processes.worker_pid, 9);
    assert!(wait_pid_dead(processes.worker_pid, Duration::from_secs(8)));
    let observed = task_status_json(data_dir.path(), &processes.id).expect("active durable status");
    assert_eq!(
        observed["state"], "running",
        "read reconciliation must not make a live nested harness unreachable"
    );

    vyane()
        .env("PATH", &processes.path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &processes.id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("worker process is gone"));
    assert!(wait_group_empty(
        processes.harness_pgid,
        Duration::from_secs(8)
    ));
    assert!(!processes.sidecar.exists());
}

/// Rows written terminal by an older binary (or an external recovery action)
/// must not make an exact nested sidecar unreachable through `task cancel`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn terminal_metadata_cancel_still_cleans_orphaned_nested_harness() {
    use vyane_task::{FailureCode, SqliteTaskStore, TaskStore as _};

    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let processes = spawn_stubborn_detached_harness(
        &config_dir,
        &data_dir,
        &bin_dir,
        "recover terminal orphan",
    )
    .await;

    unix_signal_pid(processes.worker_pid, 9);
    assert!(wait_pid_dead(processes.worker_pid, Duration::from_secs(8)));
    let store = SqliteTaskStore::open(data_dir.path().join("tasks.sqlite3"))
        .expect("open durable task store");
    let running = store
        .get("local", &processes.id)
        .expect("read durable row")
        .expect("durable row");
    let terminal = store
        .interrupt(
            "local",
            &running.id,
            running.revision,
            running.executor_epoch,
            FailureCode::WorkerLost,
            chrono::Utc::now(),
        )
        .expect("simulate older terminal recovery");
    assert_eq!(terminal.state.to_string(), "interrupted");

    vyane()
        .env("PATH", &processes.path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &processes.id])
        .assert()
        .success()
        .stdout(predicate::str::contains("already interrupted"));
    assert!(wait_group_empty(
        processes.harness_pgid,
        Duration::from_secs(8)
    ));
    assert!(!processes.sidecar.exists());
}

/// A legacy/external recovery writer may terminalize metadata while the exact
/// worker is merely SIGSTOP'ed. Terminal cancel must kill that outer controller
/// too, otherwise the killed nested child remains its unreapable zombie.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn terminal_metadata_cancel_kills_stopped_outer_and_nested_groups() {
    use vyane_task::{FailureCode, SqliteTaskStore, TaskStore as _};

    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let processes = spawn_stubborn_detached_harness(
        &config_dir,
        &data_dir,
        &bin_dir,
        "terminalize stopped outer",
    )
    .await;
    unix_signal_pid(processes.worker_pid, 19);
    assert!(unix_pid_alive(processes.worker_pid));
    assert!(unix_pid_alive(processes.harness_pid));

    let store = SqliteTaskStore::open(data_dir.path().join("tasks.sqlite3"))
        .expect("open durable task store");
    let running = store
        .get("local", &processes.id)
        .expect("read durable row")
        .expect("durable row");
    store
        .interrupt(
            "local",
            &running.id,
            running.revision,
            running.executor_epoch,
            FailureCode::ControlUnavailable,
            chrono::Utc::now(),
        )
        .expect("simulate external terminal recovery");

    vyane()
        .env("PATH", &processes.path)
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &processes.id])
        .assert()
        .success()
        .stdout(predicate::str::contains("already interrupted"));
    assert!(wait_group_empty(
        processes.worker_pgid,
        Duration::from_secs(8)
    ));
    assert!(wait_group_empty(
        processes.harness_pgid,
        Duration::from_secs(8)
    ));
    assert!(!processes.sidecar.exists());
}

/// Acceptance #4: a hand-crafted task dir with `state: running` + a dead pid is
/// shown as `died` by `task list`, and `task status` exits nonzero with a clear
/// message.
// Requires Unix detached process/session identity and group control.
#[cfg(unix)]
#[tokio::test]
async fn orphan_running_with_dead_pid_shows_died() {
    let data_dir = common::private_tempdir();
    let id = "0198c0de-0000-7000-8000-00000000dead";
    let task_dir = data_dir.path().join("tasks").join(id);
    fs::create_dir_all(&task_dir).expect("create task dir");

    // A pid that cannot exist (kill(pid,0) → ESRCH → dead).
    let dead_pid = i32::MAX;
    let status = json!({
        "schema": 1,
        "run_id": id,
        "pid": dead_pid,
        "pgid": dead_pid,
        "state": "running",
        "started_at": "2026-01-01T00:00:00Z",
        "target": "test/test-model (openai_chat)"
    });
    fs::write(
        task_dir.join("status.json"),
        serde_json::to_string_pretty(&status).expect("serialize status"),
    )
    .expect("write status");

    // `task list` shows it as died.
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("died"))
        .stdout(predicate::str::contains(id));

    // `task list --json` reports state died for that id.
    let out = vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let rows: Value = serde_json::from_slice(&out).expect("task list json");
    let row = rows
        .as_array()
        .expect("array")
        .iter()
        .find(|r| r["id"] == id)
        .expect("row present");
    assert_eq!(row["state"], "died");

    // `task status` exits nonzero with a clear "died" message and the on-disk
    // file is NOT rewritten (still says running).
    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", id])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("died"));

    let on_disk: Value = serde_json::from_str(
        &fs::read_to_string(task_dir.join("status.json")).expect("read status file"),
    )
    .expect("parse status file");
    assert_eq!(
        on_disk["state"], "running",
        "orphan detection must not rewrite the status file"
    );
}

/// Acceptance #5: `task list` orders most-recent-first and `--json` parses.
// MockServer-backed detached CLI fixtures use two workers so delayed or
// concurrent wire paths stay schedulable under suite load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_list_orders_recent_first_and_json_parses() {
    let server = MockServer::start().await;
    mock_openai_delayed(&server, "quick", Duration::from_millis(50)).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    // Run three detached dispatches in sequence; uuidv7 ids are time-ordered,
    // so the last spawned must sort first.
    let mut ids = Vec::new();
    for i in 0..3 {
        let out = vyane()
            .env("VYANE_CLI_TEST_KEY", "sk-test")
            .env("VYANE_DATA_DIR", data_dir.path())
            .arg("--config")
            .arg(&config)
            .args([
                "dispatch",
                &format!("task {i}"),
                "--target",
                "review",
                "--detach",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
        ids.push(id);
        // Small gap so started_at differs and ordering is unambiguous.
        std::thread::sleep(Duration::from_millis(30));
    }

    // Let them all finish.
    for id in &ids {
        poll_until_terminal(data_dir.path(), id, Duration::from_secs(15));
    }

    let out = vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let rows: Value = serde_json::from_slice(&out).expect("task list json");
    let listed: Vec<String> = rows
        .as_array()
        .expect("array")
        .iter()
        .map(|r| r["id"].as_str().expect("id string").to_string())
        .collect();

    assert_eq!(listed.len(), 3);
    // Most-recent-first: reverse of spawn order.
    let mut expected = ids.clone();
    expected.reverse();
    assert_eq!(listed, expected, "task list must be most-recent-first");

    // Every row parses with the documented fields.
    for row in rows.as_array().expect("array") {
        assert!(row["id"].is_string());
        assert!(row["state"].is_string());
        assert!(row["target"].is_string());
        assert!(row["started_at"].is_string());
    }
}

/// Whether `pid` is gone, polling `kill(pid, 0)` until it reports ESRCH or the
/// budget elapses.
///
/// A Linux zombie (`/proc/<pid>/stat` state `Z`) is still alive for this
/// helper. Production cancel uses the same `kill(pid, 0)` probe, so treating
/// `Z` as dead would let tests call `task cancel` while
/// `verify_controller_identity` still returns `Match`.
#[cfg(unix)]
fn wait_pid_dead(pid: i32, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if !unix_pid_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether the process GROUP `pgid` is empty, polling `kill(-pgid, 0)` until it
/// reports ESRCH (no members) or the budget elapses.
#[cfg(unix)]
fn wait_group_empty(pgid: i32, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if !unix_group_has_members(pgid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Test-local group-liveness probe: `kill(-pgid, 0)` returns 0 while ≥1 member
/// exists, ESRCH once the group is empty.
#[cfg(unix)]
fn unix_group_has_members(pgid: i32) -> bool {
    let Some(pid) = (pgid > 0)
        .then(|| rustix::process::Pid::from_raw(pgid))
        .flatten()
    else {
        return false;
    };
    let result = rustix::process::test_kill_process_group(pid);
    result.is_ok() || matches!(result, Err(rustix::io::Errno::PERM))
}

/// Test-local liveness probe (the crate's own `pid_alive` is not part of the
/// public test surface). `kill(pid, 0)`: rc==0 → alive; ESRCH → dead; EPERM →
/// alive (exists but not signalable).
#[cfg(unix)]
fn unix_pid_alive(pid: i32) -> bool {
    let Some(pid) = (pid > 0)
        .then(|| rustix::process::Pid::from_raw(pid))
        .flatten()
    else {
        return false;
    };
    let result = rustix::process::test_kill_process(pid);
    result.is_ok() || matches!(result, Err(rustix::io::Errno::PERM))
}

#[cfg(target_os = "linux")]
fn unix_signal_pid(pid: i32, signal: i32) {
    let pid = rustix::process::Pid::from_raw(pid).expect("positive worker pid");
    let signal = rustix::process::Signal::from_named_raw(signal).expect("named signal");
    rustix::process::kill_process(pid, signal)
        .unwrap_or_else(|error| panic!("signal {signal:?} to pid {pid} failed: {error}"));
}

#[cfg(unix)]
#[test]
fn legacy_detached_task_without_persistence_exits_zero_and_omits_the_field() {
    use std::os::unix::fs::PermissionsExt as _;

    let data = common::private_tempdir();
    let path = data.path().join("tasks.sqlite3");
    let connection = rusqlite::Connection::open(&path).expect("open legacy task database");
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .expect("enable foreign keys");
    connection
        .pragma_update(None, "journal_mode", "DELETE")
        .expect("delete journal");
    connection
        .execute_batch(include_str!("../../vyane-task/migrations/0001_tasks.sql"))
        .expect("apply v1 schema");
    connection
        .execute_batch(include_str!(
            "../../vyane-task/migrations/0002_owner_scope.sql"
        ))
        .expect("apply v2 schema");
    connection
        .execute(
            "INSERT INTO tasks (
                owner, id, record_schema, kind, origin, state, task_digest, target_key,
                created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision,
                executor_epoch, controller_kind, controller_instance_id, ledger_run_id
             ) VALUES (
                'local', 'old-task', 1, 'dispatch', 'cli_detached', 'succeeded',
                '0123456789abcdef', 'review',
                0, 1000, 2000, 2000, 2, 1,
                'in_process', 'server-a', 'run-old'
             )",
            [],
        )
        .expect("insert legacy task");
    connection
        .pragma_update(None, "user_version", 2)
        .expect("mark schema v2");
    drop(connection);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("restrict database");

    let output = vyane()
        .env("VYANE_DATA_DIR", data.path())
        .args(["task", "status", "old-task", "--json"])
        .assert()
        .success()
        .stderr(predicate::str::contains("persistence failed").not())
        .get_output()
        .stdout
        .clone();
    let status: Value = serde_json::from_slice(&output).expect("status json");
    assert_eq!(status["state"], "succeeded");
    assert_eq!(status["ledger_run_id"], "run-old");
    assert!(status.get("persistence").is_none());
}

#[cfg(target_os = "linux")]
fn write_counting_fake_claude(dir: &TempDir, calls: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let bin = dir.path().join("claude");
    let script = format!(
        "#!/bin/sh\nset -eu\nwhile IFS= read -r _; do :; done\nprintf x >> '{}'\nprintf '%s\\n' '{{\"result\":\"once\",\"session_id\":\"native-new\"}}'\n",
        calls.display()
    );
    fs::write(&bin, script).expect("write counting fake claude");
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
        .expect("make counting fake claude executable");
    bin
}

#[cfg(target_os = "linux")]
fn spawn_counting_detached(
    data_dir: &Path,
    block_ledger: bool,
) -> (String, std::path::PathBuf, TempDir, TempDir) {
    let config_dir = common::private_tempdir();
    let bin_dir = common::private_tempdir();
    let calls = bin_dir.path().join("calls");
    write_counting_fake_claude(&bin_dir, &calls);
    let config = write_config(&config_dir, &harness_config());
    if block_ledger {
        fs::create_dir(data_dir.join("ledger.jsonl")).expect("block ledger path");
    }
    let path = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = vyane()
        .env("PATH", &path)
        .env("VYANE_DATA_DIR", data_dir)
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "count me", "--target", "builder", "--detach"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(out).expect("utf8 id").trim().to_string();
    (id, calls, config_dir, bin_dir)
}

#[cfg(target_os = "linux")]
#[test]
fn detached_task_status_exits_three_when_ledger_persistence_fails() {
    let data_dir = common::private_tempdir();
    let (id, calls, _config_dir, _bin_dir) = spawn_counting_detached(data_dir.path(), true);
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");
    assert!(
        status["ledger_run_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    assert_eq!(status["persistence"]["ledger"]["state"], "failed");
    assert_eq!(status["persistence"]["ledger"]["kind"], "io");
    assert_eq!(status["persistence"]["session"]["state"], "not_requested");
    assert_eq!(fs::read(&calls).expect("call count"), b"x");

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", &id, "--json"])
        .assert()
        .code(3)
        .stderr(predicate::str::contains(
            "ledger (io) persistence failed after the run finished",
        ))
        .stderr(predicate::str::contains("must not be repeated"));
}

#[cfg(target_os = "linux")]
#[test]
fn detached_task_status_exits_zero_when_persistence_succeeds() {
    let data_dir = common::private_tempdir();
    let (id, calls, _config_dir, _bin_dir) = spawn_counting_detached(data_dir.path(), false);
    let status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(15));
    assert_eq!(status["state"], "succeeded");
    assert_eq!(status["persistence"]["ledger"]["state"], "saved");
    assert_eq!(status["persistence"]["session"]["state"], "not_requested");
    assert_eq!(fs::read(&calls).expect("call count"), b"x");

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "status", &id])
        .assert()
        .success()
        .stderr(predicate::str::contains("persistence failed").not());
}

/// Liveness of a worker pid the test just read from its own running task row.
fn worker_pid_alive(pid: i32) -> bool {
    #[cfg(unix)]
    {
        unix_pid_alive(pid)
    }
    #[cfg(windows)]
    {
        vyane_core::proc::pid_running(i64::from(pid)).unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

/// Cleans up after [`detach_releases_captured_stdio_while_worker_runs`] when an
/// assertion fails: kills the exact submitter child this test spawned, then
/// cancels every task in the test's private data dir through `task cancel`
/// (which only terminates a worker whose recorded birth fingerprint matches).
struct DetachedSubmitCleanup {
    data_dir: std::path::PathBuf,
    submitter: Option<std::process::Child>,
    armed: bool,
}

impl Drop for DetachedSubmitCleanup {
    fn drop(&mut self) {
        if let Some(mut child) = self.submitter.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if !self.armed {
            return;
        }
        let Ok(entries) = fs::read_dir(self.data_dir.join("tasks")) else {
            return;
        };
        for entry in entries.flatten() {
            let id = entry.file_name().to_string_lossy().into_owned();
            let _ = std::process::Command::new(assert_cmd::cargo::cargo_bin("vyane"))
                .env("VYANE_DATA_DIR", &self.data_dir)
                .args(["task", "cancel", &id])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

/// `--detach` hands the run to a background worker, so a caller that captures
/// the submitter's stdout and stderr through pipes (`$(vyane dispatch
/// --detach …)`, a pipeline, a parent reading to EOF) must see both pipes close
/// as soon as the submitter exits. The worker must not hold any of the
/// submitter's stdio handles; it is still running (its target answers only
/// after 90 s) when the caller reaches EOF.
// Detached long-delay MockServer fixtures need independent Tokio workers so
// the delayed target stays schedulable while the parent CLI returns/cancels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detach_releases_captured_stdio_while_worker_runs() {
    use std::io::Read as _;
    use std::process::Stdio;

    // Generous for a loaded machine, far below the target delay: a submitter
    // whose pipes are held by the worker reaches EOF only when the worker exits.
    const SUBMIT_BUDGET: Duration = Duration::from_secs(30);
    const TARGET_DELAY: Duration = Duration::from_secs(90);

    let server = MockServer::start().await;
    mock_openai_delayed(&server, "never delivered", TARGET_DELAY).await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = write_config(&config_dir, &config_for(&server));

    let started = Instant::now();
    let mut submitter = std::process::Command::new(assert_cmd::cargo::cargo_bin("vyane"))
        .env("VYANE_CLI_TEST_KEY", "sk-test")
        .env("VYANE_DATA_DIR", data_dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "hold no stdio",
            "--target",
            "review",
            "--detach",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn detached dispatch");
    let stdout = submitter.stdout.take().expect("stdout pipe");
    let stderr = submitter.stderr.take().expect("stderr pipe");
    let mut cleanup = DetachedSubmitCleanup {
        data_dir: data_dir.path().to_path_buf(),
        submitter: Some(submitter),
        armed: true,
    };

    let (sender, receiver) = std::sync::mpsc::channel();
    for (name, mut pipe) in [
        ("stdout", Box::new(stdout) as Box<dyn std::io::Read + Send>),
        ("stderr", Box::new(stderr)),
    ] {
        let sender = sender.clone();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            let _ = sender.send((name, bytes));
        });
    }
    drop(sender);

    let mut captured_stdout = Vec::new();
    let mut captured_stderr = Vec::new();
    for _ in 0..2 {
        let remaining = SUBMIT_BUDGET.saturating_sub(started.elapsed());
        let (name, bytes) = receiver.recv_timeout(remaining).unwrap_or_else(|_| {
            panic!(
                "captured submitter stdio did not reach EOF within {SUBMIT_BUDGET:?}; \
                 the detached worker still holds an inherited stdio handle"
            )
        });
        if name == "stdout" {
            captured_stdout = bytes;
        } else {
            captured_stderr = bytes;
        }
    }
    let eof_after = started.elapsed();

    let mut submitter = cleanup.submitter.take().expect("submitter child");
    let status = loop {
        if let Some(status) = submitter.try_wait().expect("poll submitter") {
            break status;
        }
        if started.elapsed() >= SUBMIT_BUDGET {
            cleanup.submitter = Some(submitter);
            panic!("submitter did not exit within {SUBMIT_BUDGET:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "detached dispatch failed: {}",
        String::from_utf8_lossy(&captured_stderr)
    );
    let id = String::from_utf8(captured_stdout)
        .expect("utf8 id")
        .trim()
        .to_string();
    assert!(!id.is_empty(), "expected a run id on captured stdout");

    // The worker is alive after the caller already saw EOF, so EOF did not
    // wait on the worker's exit.
    let deadline = Instant::now() + Duration::from_secs(30);
    let pid = loop {
        if let Some(status) = task_status_json(data_dir.path(), &id)
            && status["state"] == "running"
            && let Some(pid) = status["controller"]["pid"].as_i64()
        {
            break pid as i32;
        }
        assert!(
            Instant::now() < deadline,
            "worker never reached running; status = {:?}",
            task_status_json(data_dir.path(), &id)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        worker_pid_alive(pid),
        "worker pid {pid} must still be running after the caller reached EOF ({eof_after:?})"
    );

    vyane()
        .env("VYANE_DATA_DIR", data_dir.path())
        .args(["task", "cancel", &id])
        .timeout(Duration::from_secs(60))
        .assert()
        .success();
    cleanup.armed = false;
}

/// Windows `task cancel` acceptance against real detached workers. Windows has
/// no SIGTERM and no POSIX process group, so graceful cancel goes through the
/// durable `cancelling` state and forced cleanup terminates the exact recorded
/// worker by birth fingerprint. Every process these tests observe or clean up
/// was started by the test itself and is identified by pid plus creation time,
/// never by name.
#[cfg(windows)]
mod windows_cancel {
    use super::*;

    /// One exact process generation: a pid plus its creation time.
    #[derive(Clone, Copy, Debug)]
    struct Birth {
        pid: i32,
        start: u64,
    }

    impl Birth {
        fn capture(pid: i32) -> Self {
            let start = vyane_core::proc::windows_process_start_time(i64::from(pid))
                .unwrap_or_else(|error| panic!("read creation time of pid {pid}: {error}"));
            Self { pid, start }
        }

        /// Whether this exact generation is still running. A reused pid has a
        /// different creation time and therefore reads as dead.
        fn alive(self) -> bool {
            vyane_core::proc::windows_process_start_time(i64::from(self.pid))
                .is_ok_and(|start| start == self.start)
        }

        fn wait_dead(self, budget: Duration) -> bool {
            let deadline = Instant::now() + budget;
            loop {
                if !self.alive() {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// Terminates, by exact birth only, a worker a failed assertion left
    /// running. A generation that already exited is never touched.
    struct ExactCleanup(Birth);

    impl Drop for ExactCleanup {
        fn drop(&mut self) {
            let _ = vyane_core::proc::kill_exact_process(i64::from(self.0.pid), self.0.start);
        }
    }

    struct DetachedWorker {
        id: String,
        worker: Birth,
        _cleanup: ExactCleanup,
    }

    /// Submit a detached direct-HTTP dispatch whose upstream answer is delayed
    /// far beyond the test, then wait until its worker is running.
    fn spawn_running_worker(
        config_dir: &TempDir,
        data_dir: &TempDir,
        server: &MockServer,
        task: &str,
    ) -> DetachedWorker {
        let config = write_config(config_dir, &config_for(server));
        let out = vyane()
            .env("VYANE_CLI_TEST_KEY", "sk-test")
            .env("VYANE_DATA_DIR", data_dir.path())
            .arg("--config")
            .arg(&config)
            .args(["dispatch", task, "--target", "review", "--detach"])
            .timeout(Duration::from_secs(60))
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let id = String::from_utf8(out).expect("utf8 id").trim().to_string();

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = task_status_json(data_dir.path(), &id)
                && status["state"] == "running"
                && let Some(pid) = status["controller"]["pid"].as_i64()
            {
                let worker = Birth::capture(pid as i32);
                return DetachedWorker {
                    id,
                    worker,
                    _cleanup: ExactCleanup(worker),
                };
            }
            assert!(
                Instant::now() < deadline,
                "worker never reached running; status = {:?}",
                task_status_json(data_dir.path(), &id)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn worker_fingerprint(data_dir: &Path, id: &str) -> String {
        let connection = rusqlite::Connection::open(data_dir.join("tasks.sqlite3"))
            .expect("open durable task database");
        connection
            .query_row(
                "SELECT controller_birth_fingerprint FROM tasks WHERE owner = 'local' AND id = ?1",
                rusqlite::params![id],
                |row| row.get::<_, String>(0),
            )
            .expect("read worker fingerprint")
    }

    /// Overwrite the recorded worker birth fingerprint in the durable row.
    fn set_worker_fingerprint(data_dir: &Path, id: &str, fingerprint: &str) {
        let connection = rusqlite::Connection::open(data_dir.join("tasks.sqlite3"))
            .expect("open durable task database");
        let changed = connection
            .execute(
                "UPDATE tasks SET controller_birth_fingerprint = ?1 WHERE owner = 'local' AND id = ?2",
                rusqlite::params![fingerprint, id],
            )
            .expect("update worker fingerprint");
        assert_eq!(changed, 1, "durable row for {id} was not updated");
    }

    /// Graceful cancel: the canceller records `cancelling`, the worker observes
    /// it, unwinds its dispatch and settles `cancelled`, then exits.
    // Detached long-delay MockServer fixtures need independent Tokio workers so
    // the delayed target stays schedulable while the parent CLI returns/cancels.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_settles_cancelled_and_ends_the_worker() {
        let server = MockServer::start().await;
        mock_openai_delayed(&server, "never delivered", Duration::from_secs(90)).await;
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let running = spawn_running_worker(&config_dir, &data_dir, &server, "cancel on windows");

        vyane()
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &running.id])
            .timeout(Duration::from_secs(60))
            .assert()
            .success()
            .stdout(predicate::str::contains("cancelled"));

        assert!(
            running.worker.wait_dead(Duration::from_secs(10)),
            "worker pid {} survived task cancel",
            running.worker.pid
        );
        let status = task_status_json(data_dir.path(), &running.id).expect("terminal status");
        assert_eq!(status["state"], "cancelled");
        assert_eq!(status["failure_code"], "cancelled");
        let ledger_run_id = status["ledger_run_id"]
            .as_str()
            .expect("ledger_run_id set after cancel finalize");
        let records = ledger_records(data_dir.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["status"], "cancelled");
        assert_eq!(records[0]["run_id"], ledger_run_id);
    }

    /// Terminal metadata while the worker still runs: cancel must terminate
    /// that exact worker by birth fingerprint rather than report success over
    /// a live process.
    // Detached long-delay MockServer fixtures need independent Tokio workers so
    // the delayed target stays schedulable while the parent CLI returns/cancels.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_metadata_cancel_terminates_the_live_worker_by_fingerprint() {
        use vyane_task::{FailureCode, SqliteTaskStore, TaskStore as _};

        let server = MockServer::start().await;
        mock_openai_delayed(&server, "never delivered", Duration::from_secs(90)).await;
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let running =
            spawn_running_worker(&config_dir, &data_dir, &server, "terminalize live worker");

        let store = SqliteTaskStore::open(data_dir.path().join("tasks.sqlite3"))
            .expect("open durable task store");
        let record = store
            .get("local", &running.id)
            .expect("read durable row")
            .expect("durable row");
        store
            .interrupt(
                "local",
                &record.id,
                record.revision,
                record.executor_epoch,
                FailureCode::ControlUnavailable,
                chrono::Utc::now(),
            )
            .expect("simulate external terminal recovery");
        drop(store);
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            running.worker.alive(),
            "terminal metadata alone must not stop the worker"
        );

        vyane()
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &running.id])
            .timeout(Duration::from_secs(60))
            .assert()
            .success()
            .stdout(predicate::str::contains("already interrupted"));
        assert!(
            running.worker.wait_dead(Duration::from_secs(10)),
            "worker pid {} survived terminal cancel cleanup",
            running.worker.pid
        );
    }

    /// A worker whose recorded birth fingerprint does not match the live
    /// process is never terminated: cancel exits nonzero and the worker keeps
    /// running. Restoring the genuine fingerprint makes the same row's cleanup
    /// terminate exactly that worker.
    // Detached long-delay MockServer fixtures need independent Tokio workers so
    // the delayed target stays schedulable while the parent CLI returns/cancels.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forged_worker_fingerprint_refuses_cancel_and_kills_nothing() {
        let server = MockServer::start().await;
        mock_openai_delayed(&server, "never delivered", Duration::from_secs(90)).await;
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let running = spawn_running_worker(&config_dir, &data_dir, &server, "forged identity");

        let genuine = worker_fingerprint(data_dir.path(), &running.id);
        let (prefix, start) = genuine.rsplit_once(':').expect("windows fingerprint");
        let start: u64 = start.parse().expect("creation time");
        let forged = format!("{prefix}:{}", start.wrapping_add(1));
        set_worker_fingerprint(data_dir.path(), &running.id, &forged);

        vyane()
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &running.id])
            .timeout(Duration::from_secs(60))
            .assert()
            .code(1)
            .stderr(predicate::str::contains("process identity mismatch"));
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            running.worker.alive(),
            "a forged birth fingerprint must not terminate the worker"
        );
        let status = task_status_json(data_dir.path(), &running.id).expect("refused status");
        assert_eq!(status["state"], "interrupted");
        assert_eq!(status["failure_code"], "control_unavailable");

        set_worker_fingerprint(data_dir.path(), &running.id, &genuine);
        vyane()
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &running.id])
            .timeout(Duration::from_secs(60))
            .assert()
            .success();
        assert!(
            running.worker.wait_dead(Duration::from_secs(10)),
            "worker survived cancel after its genuine fingerprint was restored"
        );
    }
}

/// Windows CLI-harness lifecycle against real Vyane commands and a std-only
/// fake `claude` compiled from `test-support/gated_cli.rs`. In detached runs the
/// harness leader is held suspended until its exact identity is recorded in
/// the private controller sidecar, and the worker's kill-on-close Job Object
/// owns the whole harness tree. Every process these tests observe or clean up
/// was started by the test and is identified by pid plus creation time.
#[cfg(windows)]
mod windows_harness {
    use super::*;
    use crate::gated_cli::{Birth, ExactCleanup, build_gated_cli, wait_for_pid_file};

    struct DetachedHarness {
        id: String,
        path: std::ffi::OsString,
        sidecar: std::path::PathBuf,
        worker: Birth,
        leader: Birth,
        grandchild: Birth,
        _cleanup: ExactCleanup,
    }

    /// `PATH` with the fake CLI directory first, so the worker resolves it as
    /// `claude`.
    fn fixture_path(bin_dir: &Path) -> std::ffi::OsString {
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let mut entries = vec![bin_dir.to_path_buf()];
        entries.extend(std::env::split_paths(&inherited));
        std::env::join_paths(entries).expect("join PATH")
    }

    fn submit(
        config_dir: &TempDir,
        data_dir: &TempDir,
        path: &std::ffi::OsStr,
        task: &str,
    ) -> String {
        let config = write_config(config_dir, &harness_config());
        let out = vyane()
            .env("PATH", path)
            .env("VYANE_DATA_DIR", data_dir.path())
            .arg("--config")
            .arg(&config)
            .args(["dispatch", task, "--target", "builder", "--detach"])
            .timeout(Duration::from_secs(60))
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).expect("utf8 id").trim().to_string()
    }

    /// Start a detached harness run whose fake CLI starts a grandchild and
    /// waits, then wait until the worker row, the harness sidecar and both
    /// fixture pid files are observable.
    fn spawn_harness_tree(
        config_dir: &TempDir,
        data_dir: &TempDir,
        bin_dir: &TempDir,
        task: &str,
    ) -> DetachedHarness {
        build_gated_cli(bin_dir.path(), "claude", "tree");
        let path = fixture_path(bin_dir.path());
        let id = submit(config_dir, data_dir, &path, task);
        let sidecar = data_dir
            .path()
            .join("tasks")
            .join(&id)
            .join("harness-controller.json");
        let grandchild_file = bin_dir.path().join("grandchild.pid");

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let status = task_status_json(data_dir.path(), &id);
            let controller = fs::read(&sidecar)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            if let (Some(status), Some(controller), Some(grandchild)) = (
                status,
                controller,
                wait_for_pid_file(&grandchild_file, Duration::ZERO),
            ) && status["state"] == "running"
                && let (Some(worker), Some(harness)) = (
                    status["controller"]["pid"].as_i64(),
                    controller["pid"].as_i64(),
                )
            {
                let leader = wait_for_pid_file(&bin_dir.path().join("leader.pid"), Duration::ZERO)
                    .expect("leader pid is published before the grandchild");
                assert_eq!(
                    i64::from(leader),
                    harness,
                    "the sidecar must name the harness leader that ran"
                );
                assert!(
                    controller["birth_fingerprint"]
                        .as_str()
                        .is_some_and(|fingerprint| fingerprint.starts_with("windows:")),
                    "the sidecar must carry a Windows birth fingerprint: {controller}"
                );
                let worker = Birth::capture(worker as u32);
                let leader = Birth::capture(leader);
                let grandchild = Birth::capture(grandchild);
                return DetachedHarness {
                    id,
                    path,
                    sidecar,
                    worker,
                    leader,
                    grandchild,
                    _cleanup: ExactCleanup(vec![worker, leader, grandchild]),
                };
            }
            assert!(
                Instant::now() < deadline,
                "detached harness tree never became observable; status = {:?}",
                task_status_json(data_dir.path(), &id)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn assert_tree_alive(processes: &DetachedHarness) {
        assert!(processes.worker.alive(), "worker must be alive");
        assert!(processes.leader.alive(), "harness leader must be alive");
        assert!(
            processes.grandchild.alive(),
            "harness grandchild must be alive"
        );
    }

    fn assert_tree_gone(processes: &DetachedHarness, after: &str) {
        for (name, birth) in [
            ("harness leader", processes.leader),
            ("harness grandchild", processes.grandchild),
            ("worker", processes.worker),
        ] {
            assert!(
                birth.wait_dead(Duration::from_secs(15)),
                "{name} pid {} survived {after}",
                birth.pid
            );
        }
    }

    /// No vendor binary, account, or network is needed to check the Windows
    /// foreground admission boundary: the same fake target must stay unstarted
    /// for write/full and complete when asked to run read-only.
    #[test]
    fn foreground_events_distinguish_unsupported_mutation_from_a_read_only_run() {
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let bin_dir = common::private_tempdir();
        let workspace = common::private_tempdir();
        let workdir = workspace.path().join("DISPATCH-RECEIPT-WORKDIR-CANARY");
        fs::create_dir(&workdir).expect("workspace fixture");
        build_gated_cli(bin_dir.path(), "claude", "answer");
        let config = write_config(&config_dir, &harness_config());
        let path = fixture_path(bin_dir.path());
        const TASK: &str = "DISPATCH-RECEIPT-PROMPT-CANARY";
        let run = |sandbox: &str, exit: i32| -> Vec<Value> {
            let assertion = vyane()
                .current_dir(&workdir)
                .env("PATH", &path)
                .env("VYANE_DATA_DIR", data_dir.path())
                .env_remove("VYANE_ENV_FILE")
                .env_remove("VYANE_RULES_MANIFEST")
                .arg("--config")
                .arg(&config)
                .args([
                    "dispatch",
                    TASK,
                    "--target",
                    "builder",
                    "--events",
                    "ndjson",
                    "--sandbox",
                    sandbox,
                    "--workdir",
                ])
                .arg(&workdir)
                .timeout(Duration::from_secs(60))
                .assert()
                .code(exit);
            std::str::from_utf8(&assertion.get_output().stdout)
                .expect("event stream is UTF-8")
                .lines()
                .map(|line| {
                    assert!(!line.contains(TASK));
                    assert!(!line.contains("DISPATCH-RECEIPT-WORKDIR-CANARY"));
                    let event: Value = serde_json::from_str(line).expect("dispatch event");
                    assert_eq!(event["schema"], "vyane-dispatch-events.v1");
                    event
                })
                .collect()
        };
        for sandbox in ["write", "full"] {
            let receipts = run(sandbox, 1);
            assert_eq!(receipts.len(), 1, "{receipts:?}");
            let receipt = &receipts[0];
            assert_eq!(receipt["type"], "error");
            assert_eq!(receipt["exit_code"], 1);
            assert_eq!(receipt["admission_reason"], "workdir_pinning_unavailable");
            assert_eq!(receipt["message"], receipt["error"]);
            assert!(receipt.get("run_id").is_none());
            assert!(!bin_dir.path().join("ran").exists(), "fake harness ran");
            assert!(!data_dir.path().join("ledger.jsonl").exists());
            assert_no_task_dir(data_dir.path());
        }
        let receipts = run("read-only", 0);
        let start = receipts.first().expect("start event");
        assert_eq!(start["type"], "start");
        assert_eq!(start["sandbox"], "read-only");
        assert_eq!(start["chain_length"], 1);
        let result = receipts.last().expect("terminal result");
        assert_eq!(result["type"], "result");
        assert_eq!(result["status"], "success");
        assert_eq!(result["output"], "gated final");
        assert_eq!(result["attempts"], 1);
        assert_eq!(result["persistence"]["ledger"]["state"], "saved");
        assert!(
            receipts
                .iter()
                .all(|event| event.get("admission_reason").is_none())
        );
        assert!(
            bin_dir.path().join("ran").exists(),
            "read-only fixture did not run"
        );
        let records = ledger_records(data_dir.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["status"], "success");
        assert_eq!(records[0]["run_id"], start["run_id"]);
        assert_eq!(records[0]["run_id"], result["run_id"]);
    }

    /// A detached CLI-harness run passes the start gate, completes, and records
    /// its output and ledger row.
    #[test]
    fn detached_harness_run_completes_and_records_output() {
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let bin_dir = common::private_tempdir();
        build_gated_cli(bin_dir.path(), "claude", "answer");
        let path = fixture_path(bin_dir.path());
        let id = submit(&config_dir, &data_dir, &path, "gated detached answer");

        let final_status = poll_until_terminal(data_dir.path(), &id, Duration::from_secs(60));
        assert_eq!(final_status["state"], "succeeded", "{final_status}");
        let ledger_run_id = final_status["ledger_run_id"]
            .as_str()
            .expect("ledger_run_id set on success")
            .to_string();
        let output = vyane()
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "status", &id, "--output"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        assert_eq!(
            String::from_utf8(output).expect("utf8").trim(),
            "gated final"
        );
        let records = ledger_records(data_dir.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["status"], "success");
        assert_eq!(records[0]["run_id"], ledger_run_id.as_str());
        assert!(
            bin_dir.path().join("ran").exists(),
            "the fake CLI never ran"
        );
        assert!(
            !data_dir
                .path()
                .join("tasks")
                .join(&id)
                .join("harness-controller.json")
                .exists(),
            "a stopped harness left its controller sidecar"
        );
    }

    /// Graceful cancel reaches the harness through the worker: its whole Job
    /// Object (leader and grandchild) ends, and the row settles `cancelled`.
    #[test]
    fn cancel_ends_the_harness_tree_and_settles_cancelled() {
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let bin_dir = common::private_tempdir();
        let processes =
            spawn_harness_tree(&config_dir, &data_dir, &bin_dir, "cancel gated harness");
        assert_tree_alive(&processes);

        vyane()
            .env("PATH", &processes.path)
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &processes.id])
            .timeout(Duration::from_secs(90))
            .assert()
            .success()
            .stdout(predicate::str::contains("cancelled"));

        assert_tree_gone(&processes, "task cancel");
        let status = task_status_json(data_dir.path(), &processes.id).expect("terminal status");
        assert_eq!(status["state"], "cancelled");
        assert_eq!(status["failure_code"], "cancelled");
        assert!(
            !processes.sidecar.exists(),
            "cancel left the harness sidecar"
        );
        let records = ledger_records(data_dir.path());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["status"], "cancelled");
    }

    /// Crash recovery never kills a reused pid. After the worker dies (and its
    /// Job Object ends the harness tree), the harness sidecar's pid is made to
    /// name a different live process the test started, exactly as if Windows
    /// had reused that pid. Its creation time no longer matches the recorded
    /// birth fingerprint, so a status read stays non-destructive, `task cancel`
    /// exits nonzero, and the unrelated process keeps running.
    #[test]
    fn mismatched_harness_fingerprint_after_worker_crash_kills_nothing() {
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let bin_dir = common::private_tempdir();
        let processes = spawn_harness_tree(&config_dir, &data_dir, &bin_dir, "reused harness pid");
        assert!(
            vyane_core::proc::kill_exact_process(
                i64::from(processes.worker.pid),
                processes.worker.created
            )
            .expect("terminate the exact worker"),
            "the recorded worker generation was not running"
        );
        assert_tree_gone(&processes, "the worker's death");

        // An unrelated process that merely holds the recorded pid number.
        let mut decoy_child = std::process::Command::new(
            bin_dir
                .path()
                .join(format!("claude{}", std::env::consts::EXE_SUFFIX)),
        )
        .arg("--gated-cli-grandchild")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn decoy");
        let decoy = Birth::capture(decoy_child.id());
        let _decoy_cleanup = ExactCleanup(vec![decoy]);
        let mut controller: Value =
            serde_json::from_slice(&fs::read(&processes.sidecar).expect("read sidecar"))
                .expect("sidecar json");
        controller["pid"] = json!(decoy.pid);
        controller["pgid"] = json!(decoy.pid);
        fs::write(
            &processes.sidecar,
            serde_json::to_vec(&controller).expect("sidecar bytes"),
        )
        .expect("rewrite sidecar");

        let observed = task_status_json(data_dir.path(), &processes.id).expect("status");
        assert_eq!(
            observed["state"], "running",
            "an unverifiable sidecar must keep the row controllable"
        );
        vyane()
            .env("PATH", &processes.path)
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &processes.id])
            .timeout(Duration::from_secs(90))
            .assert()
            .code(1)
            .stderr(predicate::str::contains("nested harness identity mismatch"));
        assert!(
            decoy.alive(),
            "a mismatched harness fingerprint terminated an unrelated process"
        );
        assert!(
            processes.sidecar.exists(),
            "a refused cleanup removed the sidecar"
        );
        decoy.kill_exact();
        let _ = decoy_child.wait();
    }
    /// Killing the worker closes its kill-on-close Job Object, so no harness
    /// process outlives it. A later cancel finds the worker gone, clears the
    /// dead harness sidecar, and records `worker_lost`.
    #[test]
    fn killing_the_worker_ends_the_harness_tree() {
        let config_dir = common::private_tempdir();
        let data_dir = common::private_tempdir();
        let bin_dir = common::private_tempdir();
        let processes = spawn_harness_tree(&config_dir, &data_dir, &bin_dir, "crash gated worker");
        assert_tree_alive(&processes);

        assert!(
            vyane_core::proc::kill_exact_process(
                i64::from(processes.worker.pid),
                processes.worker.created
            )
            .expect("terminate the exact worker"),
            "the recorded worker generation was not running"
        );
        assert_tree_gone(&processes, "the worker's death");

        vyane()
            .env("PATH", &processes.path)
            .env("VYANE_DATA_DIR", data_dir.path())
            .args(["task", "cancel", &processes.id])
            .timeout(Duration::from_secs(90))
            .assert()
            .code(1)
            .stderr(predicate::str::contains("worker process is gone"));
        assert!(
            !processes.sidecar.exists(),
            "the dead harness sidecar was kept"
        );
        let status = task_status_json(data_dir.path(), &processes.id).expect("terminal status");
        assert_eq!(status["state"], "interrupted");
        assert_eq!(status["failure_code"], "worker_lost");
        assert_one_lost_worker_run(data_dir.path(), &processes.id);
    }
}
