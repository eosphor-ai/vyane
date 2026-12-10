//! `vyane task status` surfaces why a detached run failed, and `vyane task
//! cancel` says whether this call cancelled the task or found it already
//! terminal. Task rows and ledger records are seeded directly, so no worker
//! process or model call is involved and the checks run on every platform.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::fs;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::{Value, json};
use vyane_task::{
    ControllerRef, FailureCode, NewTask, SqliteTaskStore, TaskKind, TaskOrigin, TaskRecord,
    TaskSettlement, TaskStore as _,
};

const OWNER: &str = "local";
const SECRET: &str = "sk-live-0123456789abcdefghij";

fn vyane(data: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").unwrap();
    command
        .env("VYANE_DATA_DIR", data)
        .env_remove("RUST_LOG")
        .timeout(Duration::from_secs(30));
    command
}

fn store(data: &Path) -> SqliteTaskStore {
    SqliteTaskStore::open(data.join("tasks.sqlite3")).unwrap()
}

fn create(store: &SqliteTaskStore, id: &str) -> TaskRecord {
    store
        .create(
            OWNER,
            NewTask {
                id: id.into(),
                kind: TaskKind::Dispatch,
                origin: TaskOrigin::CliDetached,
                task_digest: "a".repeat(64),
                target_key: "claude-code".into(),
                created_at: chrono::Utc::now(),
            },
        )
        .unwrap()
}

/// A detached task whose worker settled it `failed` against `run_id`.
fn failed_task(store: &SqliteTaskStore, id: &str, run_id: &str) -> TaskRecord {
    let queued = create(store, id);
    let running = store
        .attach_controller(
            OWNER,
            id,
            queued.revision,
            queued.executor_epoch,
            ControllerRef::ProcessGroup {
                pid: 4242,
                pgid: 4242,
                started_at: chrono::Utc::now(),
                birth_fingerprint: None,
            },
            None,
            chrono::Utc::now(),
        )
        .unwrap();
    store
        .settle(
            OWNER,
            id,
            running.revision,
            running.executor_epoch,
            TaskSettlement::Failed {
                code: FailureCode::DispatchFailed,
                ledger_run_id: Some(run_id.into()),
                persistence: None,
            },
            chrono::Utc::now(),
        )
        .unwrap()
}

fn append_failed_run(data: &Path, run_id: &str, message: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let target = json!({
        "provider": "claude-code", "protocol": "anthropic_messages",
        "harness": "claude-code", "model": ""
    });
    let record = json!({
        "run_id": run_id, "owner": OWNER,
        "started_at": now, "finished_at": now,
        "task_digest": "d", "sandbox": "read-only",
        "target": target, "transport": "cli_wrap",
        "attempts": [{
            "target": target, "transport": "cli_wrap",
            "started_at": now, "duration_ms": 5,
            "outcome": {
                "result": "err", "kind": "harness_failed",
                "message": message, "failed_over": false
            }
        }],
        "status": "error",
        "error": format!("HarnessFailed: {message}"),
    });
    let path = data.join("ledger.jsonl");
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    text.push_str(&record.to_string());
    text.push('\n');
    fs::write(path, text).unwrap();
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn failed_task_status_shows_a_redacted_bounded_reason_and_the_ledger_run() {
    let data = common::private_tempdir();
    let store = store(data.path());
    let run_id = "019bbbbb-1111-7aaa-8aaa-0123456789ab";
    failed_task(&store, "failed-task", run_id);
    let long_tail = "x".repeat(2_000);
    append_failed_run(
        data.path(),
        run_id,
        &format!(
            "claude-code exited with code 1: cannot open /home/alice/work/notes.md \
             (api_key={SECRET}) C:\\Users\\Alice\\cfg.toml {long_tail}"
        ),
    );

    let text = vyane(data.path())
        .args(["task", "status", "failed-task"])
        .output()
        .unwrap();
    let human = stdout(&text);
    assert!(
        human.contains(
            "error:      harness_failed: claude-code exited with code 1: cannot open [path]"
        ),
        "{human}"
    );
    assert!(human.contains(&format!("run_id {run_id}")), "{human}");
    assert!(human.contains("vyane history --json --since"), "{human}");
    for leaked in [SECRET, "alice", "Alice", "/home/", "C:\\"] {
        assert!(!human.contains(leaked), "leaked {leaked}: {human}");
    }
    assert!(!human.contains(&long_tail), "{human}");

    let json = vyane(data.path())
        .args(["task", "status", "failed-task", "--json"])
        .output()
        .unwrap();
    assert_eq!(json.status.code(), text.status.code());
    let body: Value = serde_json::from_slice(&json.stdout).unwrap();
    // Existing fields are unchanged; the summary is additive.
    assert_eq!(body["state"], "failed");
    assert_eq!(body["failure_code"], "dispatch_failed");
    assert_eq!(body["ledger_run_id"], run_id);
    let summary = &body["failure_summary"];
    assert_eq!(summary["error_kind"], "harness_failed", "{body}");
    assert_eq!(summary["ledger_run_id"], run_id, "{body}");
    let message = summary["message"].as_str().unwrap();
    assert!(message.chars().count() <= 512, "{message}");
    assert!(message.ends_with("..."), "{message}");
    assert!(!body.to_string().contains(SECRET), "{body}");
}

#[test]
fn task_status_without_a_ledger_record_has_no_summary() {
    let data = common::private_tempdir();
    let store = store(data.path());
    failed_task(&store, "no-ledger", "019bbbbb-2222-7bbb-9bbb-ba9876543210");
    let json = vyane(data.path())
        .args(["task", "status", "no-ledger", "--json"])
        .output()
        .unwrap();
    let body: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(body["state"], "failed");
    assert!(body.get("failure_summary").is_none(), "{body}");
    let text = vyane(data.path())
        .args(["task", "status", "no-ledger"])
        .output()
        .unwrap();
    assert!(!stdout(&text).contains("error:"), "{}", stdout(&text));
}

#[test]
fn cancel_reports_cancelled_now_then_already_cancelled() {
    let data = common::private_tempdir();
    let store = store(data.path());
    create(&store, "queued-task");
    // The submitter creates the task directory before the row is queued.
    fs::create_dir_all(data.path().join("tasks").join("queued-task")).unwrap();

    vyane(data.path())
        .args(["task", "cancel", "queued-task"])
        .assert()
        .success()
        .stdout("queued-task cancelled\n");
    vyane(data.path())
        .args(["task", "cancel", "queued-task"])
        .assert()
        .success()
        .stdout("queued-task already cancelled\n");
    assert_eq!(
        store
            .get(OWNER, "queued-task")
            .unwrap()
            .unwrap()
            .state
            .to_string(),
        "cancelled"
    );
}
