//! End-to-end checks for the read-only `vyane wake-dlq` command.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use assert_cmd::Command;
use chrono::{TimeZone, Utc};
use common::CommandEnvExt;
use serde_json::Value;
use vyane_broker::{
    DEAD_LETTER_STORE_SCHEMA, FailureClass, FileDeadLetterStore, NewDeadLetter, WAKE_MESSAGE_KIND,
    WakeEnvelope,
};

/// A fake credential that must never reach any output.
const SECRET: &str = "qZ7fakeTokenValue9xK";

fn vyane(home: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_clear()
        .preserve_llvm_profile_file()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("VYANE_DATA_DIR", home.join("vyane-data"))
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("COLUMNS", "80")
        .current_dir(home)
        .timeout(Duration::from_secs(20));
    if let Some(root) = std::env::var_os("SYSTEMROOT") {
        command.env("SYSTEMROOT", root);
    }
    command
}

fn record(n: u32) -> NewDeadLetter {
    let envelope = WakeEnvelope {
        idempotency_key: format!("wake-key-{n}"),
        message_kind: WAKE_MESSAGE_KIND.to_string(),
        event_id: format!("event-{n}"),
        event_type: "build.failed".to_string(),
        source_label: "ci".to_string(),
        occurred_at: "2026-01-02T03:04:05Z".to_string(),
        category: "alert".to_string(),
        summary: format!("envelope summary {n}"),
    }
    .validate()
    .expect("valid envelope");
    NewDeadLetter {
        sender: "broker".to_string(),
        target: format!("agent-{n}"),
        transport_idempotency_key: format!("transport-{n}"),
        envelope,
        attempts: 3,
        failure_class: FailureClass::Permanent,
        last_error_code: "wake_sink_rejected",
        last_error_summary: format!("sink refused wake {n}: Authorization: Bearer {SECRET}"),
        dead_lettered_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 5, 0).unwrap(),
    }
}

/// Write a private snapshot holding `count` records and return its path.
fn populated(dir: &Path, count: u32) -> PathBuf {
    let path = dir.join("dead-letters.json");
    let mut store = FileDeadLetterStore::load(&path, 128).expect("load empty store");
    for n in 1..=count {
        store.push_and_save(record(n)).expect("save record");
    }
    if count == 0 {
        store.save().expect("save empty store");
    }
    path
}

/// Overwrite a private snapshot in place, keeping its permissions.
fn overwrite(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("overwrite snapshot");
}

fn stdout_json(output: &std::process::Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout is JSON")
}

fn assert_no_leak(output: &std::process::Output, path: &Path) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for text in [&stdout, &stderr] {
        assert!(!text.contains(SECRET), "secret leaked: {text}");
        assert!(
            !text.contains(&*path.to_string_lossy()),
            "path leaked: {text}"
        );
        assert!(!text.contains("dead-letters.json"), "file name leaked");
    }
}

fn assert_unchanged(path: &Path, before: &[u8]) {
    assert_eq!(fs::read(path).expect("snapshot still readable"), before);
}

#[test]
fn missing_file_fails_closed_and_creates_nothing() {
    let home = common::private_tempdir();
    let path = home.path().join("dead-letters.json");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    let body = stdout_json(&output);
    assert_eq!(body["status"], "error");
    assert_eq!(body["error"]["code"], "not_found");
    assert!(!path.exists(), "the command must not create the snapshot");

    let output = vyane(home.path())
        .args(["wake-dlq", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not_found"));
    assert_no_leak(&output, &path);
    assert!(!path.exists());
}

#[test]
fn empty_store_reports_zero_records() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 0);
    let before = fs::read(&path).expect("read");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let body = stdout_json(&output);
    assert_eq!(body["status"], "success");
    assert_eq!(body["total"], 0);
    assert_eq!(body["returned"], 0);
    assert_eq!(body["records"], Value::Array(Vec::new()));

    let output = vyane(home.path())
        .args(["wake-dlq", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "dead letters: 0 stored, 0 shown (newest first), 0 evicted\n"
    );
    assert_unchanged(&path, &before);
}

#[test]
fn populated_store_json_respects_limit_newest_first() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 3);
    let before = fs::read(&path).expect("read");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--limit", "2", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_no_leak(&output, &path);
    let body = stdout_json(&output);
    assert_eq!(body["status"], "success");
    assert_eq!(body["total"], 3);
    assert_eq!(body["returned"], 2);
    assert_eq!(body["evicted_count"], 0);
    let records = body["records"].as_array().expect("records");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["event_id"], "event-3");
    assert_eq!(records[1]["event_id"], "event-2");
    let first = &records[0];
    assert_eq!(first["target"], "agent-3");
    assert_eq!(first["failure_class"], "permanent");
    assert_eq!(first["attempts"], 3);
    assert_eq!(first["last_error_code"], "wake_sink_rejected");
    assert_eq!(first["category"], "alert");
    assert_eq!(first["dead_lettered_at"], "2026-01-02T03:05:00Z");
    let summary = first["last_error_summary"].as_str().expect("summary");
    assert!(summary.starts_with("sink refused wake 3"), "{summary}");
    assert!(first.get("transport_idempotency_key").is_none());
    assert!(first.get("summary").is_none());
    assert_unchanged(&path, &before);
}

#[test]
fn populated_store_human_mode_prints_summary_lines() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 2);
    let before = fs::read(&path).expect("read");

    let output = vyane(home.path())
        .args(["wake-dlq", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_no_leak(&output, &path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines[0],
        "dead letters: 2 stored, 2 shown (newest first), 0 evicted"
    );
    assert_eq!(
        lines[1],
        "#2 event-2 target=agent-2 class=permanent attempts=3 code=wake_sink_rejected at=2026-01-02T03:05:00Z"
    );
    assert!(lines[2].starts_with("    error: sink refused wake 2"));
    assert!(lines[3].starts_with("#1 event-1 "));
    assert_eq!(lines.len(), 5);

    let output = vyane(home.path())
        .args(["wake-dlq", "--limit", "1", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("dead letters: 2 stored, 1 shown"));
    assert!(!stdout.contains("event-1"));
    assert_unchanged(&path, &before);
}

#[test]
fn out_of_range_limit_exits_two() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 1);
    for limit in ["0", "129", "-1", "many"] {
        let output = vyane(home.path())
            .args(["wake-dlq", "--json", "--limit", limit, "--path"])
            .arg(&path)
            .output()
            .expect("run");
        assert_eq!(output.status.code(), Some(2), "limit {limit}");
        assert!(output.stdout.is_empty(), "limit {limit}");
    }
}

#[test]
fn corrupt_json_fails_closed_without_leaking_content() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 1);
    let corrupt = format!("{{\"schema\": \"{DEAD_LETTER_STORE_SCHEMA}\", \"token\": \"{SECRET}\"");
    overwrite(&path, corrupt.as_bytes());

    for json in [true, false] {
        let mut command = vyane(home.path());
        command.arg("wake-dlq");
        if json {
            command.arg("--json");
        }
        let output = command.arg("--path").arg(&path).output().expect("run");
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_no_leak(&output, &path);
        if json {
            let body = stdout_json(&output);
            assert_eq!(body["status"], "error");
            assert_eq!(body["error"]["code"], "malformed");
        } else {
            assert!(String::from_utf8_lossy(&output.stderr).contains("(malformed)"));
        }
    }
    assert_eq!(fs::read(&path).expect("read"), corrupt.as_bytes());
}

#[test]
fn malformed_record_with_secret_fails_closed() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 1);
    let mut snapshot: Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("snapshot JSON");
    // An unknown record key is refused, so its value must never surface.
    snapshot["records"][0]["token"] = Value::String(SECRET.to_string());
    let bytes = serde_json::to_vec(&snapshot).expect("encode");
    overwrite(&path, &bytes);

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert_no_leak(&output, &path);
    assert_eq!(stdout_json(&output)["error"]["code"], "malformed");
}

#[test]
fn wrong_schema_version_fails_closed() {
    let home = common::private_tempdir();
    let path = populated(home.path(), 1);
    let mut snapshot: Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("snapshot JSON");
    snapshot["version"] = Value::from(99);
    let bytes = serde_json::to_vec(&snapshot).expect("encode");
    overwrite(&path, &bytes);

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert_no_leak(&output, &path);
    let body = stdout_json(&output);
    assert_eq!(body["status"], "error");
    assert_eq!(body["error"]["code"], "schema");
    assert_eq!(fs::read(&path).expect("read"), bytes);
}

#[test]
fn directory_path_fails_closed() {
    let home = common::private_tempdir();
    let dir = home.path().join("dead-letters.json");
    fs::create_dir(&dir).expect("mkdir");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&dir)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert_no_leak(&output, &dir);
    assert_eq!(stdout_json(&output)["error"]["code"], "not_a_file");
}

#[test]
fn symlinked_snapshot_fails_closed() {
    let home = common::private_tempdir();
    let target = populated(home.path(), 1);
    let link = home.path().join("link.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    #[cfg(windows)]
    if std::os::windows::fs::symlink_file(&target, &link).is_err() {
        // Creating a symlink needs Developer Mode or a privilege on Windows.
        eprintln!("skipping: symlink creation is not permitted here");
        return;
    }
    let before = fs::read(&target).expect("read");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&link)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_no_leak(&output, &link);
    let body = stdout_json(&output);
    assert_eq!(body["status"], "error");
    assert_eq!(body["error"]["code"], "symlink");

    let output = vyane(home.path())
        .args(["wake-dlq", "--path"])
        .arg(&link)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("(symlink)"));
    assert_unchanged(&target, &before);
}

#[cfg(unix)]
#[test]
fn non_private_snapshot_fails_closed() {
    use std::os::unix::fs::PermissionsExt;

    let home = common::private_tempdir();
    let path = populated(home.path(), 1);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");

    let output = vyane(home.path())
        .args(["wake-dlq", "--json", "--path"])
        .arg(&path)
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(2));
    assert_no_leak(&output, &path);
    assert_eq!(stdout_json(&output)["error"]["code"], "not_private");
    let mode = fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "the command must not repair permissions");
}
