//! Acceptance for the local presence table.
//!
//! Two temporary sessions must see each other. A held lock must return inside
//! a predetermined bound. A corrupt table must fail and must not report that
//! nobody is online.

#![allow(clippy::unwrap_used)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Output;
use std::time::{Duration, Instant};

use assert_cmd::Command;
use fs4::fs_std::FileExt as _;
use serde_json::Value;
use vyane_harness::presence::presence_lock_path;

fn vyane() -> Command {
    Command::cargo_bin("vyane").expect("vyane binary")
}

fn run(args: &[&str]) -> Output {
    vyane()
        .args(args)
        .timeout(Duration::from_secs(5))
        .output()
        .expect("run vyane")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        text(&output.stdout),
        text(&output.stderr)
    );
}

fn json_ok(args: &[&str]) -> Value {
    let output = run(args);
    assert_success(&output);
    serde_json::from_slice(&output.stdout).expect("json stdout")
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn two_temporary_sessions_see_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("presence.json");
    let table = path_arg(&table);
    let first = json_ok(&[
        "presence",
        "checkin",
        "--path",
        &table,
        "--json",
        "--now",
        "1000",
        "--session",
        "alpha",
        "--label",
        "Alpha",
        "--card",
        "opaque-alpha",
        "--status",
        "editing",
    ]);
    assert_eq!(first["status"], "success");
    assert_eq!(first["written"], true);
    assert_eq!(first["agent"]["card"], "opaque-alpha");

    let second = json_ok(&[
        "presence",
        "checkin",
        "--path",
        &table,
        "--json",
        "--now",
        "1001",
        "--session",
        "beta",
        "--label",
        "Beta",
        "--card",
        "opaque-beta",
        "--status",
        "reading",
    ]);
    assert_eq!(second["online_peers"], 1);

    let alpha_sees = json_ok(&[
        "presence",
        "list",
        "--path",
        &table,
        "--json",
        "--now",
        "1002",
        "--session",
        "alpha",
    ]);
    assert_eq!(alpha_sees["count"], 1);
    assert_eq!(alpha_sees["agents"][0]["session_id"], "beta");
    assert_eq!(alpha_sees["agents"][0]["card"], "opaque-beta");

    let beta_sees = json_ok(&[
        "presence",
        "list",
        "--path",
        &table,
        "--json",
        "--now",
        "1002",
        "--session",
        "beta",
    ]);
    assert_eq!(beta_sees["agents"][0]["session_id"], "alpha");
    assert_eq!(beta_sees["agents"][0]["status"], "editing");

    let heartbeat = json_ok(&[
        "presence",
        "heartbeat",
        "--path",
        &table,
        "--json",
        "--now",
        "1003",
        "--session",
        "alpha",
    ]);
    assert_eq!(heartbeat["written"], true);
    assert_eq!(heartbeat["agent"]["card"], "opaque-alpha");
    assert_eq!(heartbeat["agent"]["status"], "editing");

    let left = json_ok(&[
        "presence",
        "leave",
        "--path",
        &table,
        "--json",
        "--now",
        "1004",
        "--session",
        "alpha",
    ]);
    assert_eq!(left["removed"], true);
    let after_leave = json_ok(&[
        "presence",
        "list",
        "--path",
        &table,
        "--json",
        "--now",
        "1005",
        "--session",
        "beta",
    ]);
    assert_eq!(after_leave["count"], 0);
    let human_empty = run(&[
        "presence",
        "list",
        "--path",
        &table,
        "--now",
        "1005",
        "--session",
        "beta",
    ]);
    assert_success(&human_empty);
    assert_eq!(text(&human_empty.stdout), "no online peers\n");
}

#[test]
fn corrupt_table_fails_instead_of_reporting_nobody_online() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("presence.json");
    let original = b"{not json";
    fs::write(&table, original).unwrap();
    let table_arg = path_arg(&table);
    let output = run(&["presence", "list", "--path", &table_arg, "--json"]);
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    for body in [&stdout, &stderr] {
        assert!(!body.contains("no online peers"), "{body}");
        assert!(!body.contains("没有人在线"), "{body}");
    }
    assert!(stderr.contains("store_corrupt"), "{stderr}");
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["status"], "error");
    assert_eq!(parsed["error"]["code"], "store_corrupt");
    assert_eq!(fs::read(&table).unwrap(), original);

    let human = run(&["presence", "list", "--path", &table_arg]);
    assert_eq!(human.status.code(), Some(1));
    let human_out = text(&human.stdout);
    let human_err = text(&human.stderr);
    assert!(human_out.is_empty(), "{human_out}");
    assert!(human_err.contains("store_corrupt"), "{human_err}");
    assert!(!human_err.contains("no online peers"));
    assert!(!human_err.contains("没有人在线"));
    assert_eq!(fs::read(&table).unwrap(), original);

    let checkin = run(&[
        "presence",
        "checkin",
        "--path",
        &table_arg,
        "--session",
        "alpha",
        "--card",
        "should-not-land",
    ]);
    assert_eq!(checkin.status.code(), Some(1));
    let checkin_out = text(&checkin.stdout);
    let checkin_err = text(&checkin.stderr);
    assert!(!checkin_out.contains("checked in"), "{checkin_out}");
    assert!(!checkin_out.contains("no online peers"), "{checkin_out}");
    assert!(checkin_err.contains("store_corrupt"), "{checkin_err}");
    assert_eq!(fs::read(&table).unwrap(), original);
}

#[test]
fn lock_timeout_returns_within_one_second() {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("presence.json");
    fs::write(&table, b"{\"agents\":{}}\n").unwrap();
    let lock_path = presence_lock_path(&table).unwrap();
    let mut held = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    held.write_all(b"held\n").unwrap();
    assert!(held.try_lock_exclusive().unwrap());

    let table_arg = path_arg(&table);
    let started = Instant::now();
    let output = run(&["presence", "list", "--path", &table_arg]);
    let elapsed = started.elapsed();
    drop(held);

    assert!(
        elapsed < Duration::from_secs(1),
        "presence list waited {elapsed:?} for a held lock"
    );
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert!(stderr.contains("store_busy"), "{stderr}");
    assert!(!stdout.contains("no online peers"));
    assert!(!stderr.contains("no online peers"));
    assert!(!stdout.contains("没有人在线"));
    assert!(!stderr.contains("没有人在线"));
}

fn presence_json(table: &str, command: &str, now: &str, extra: &[&str]) -> Value {
    let mut args = vec!["presence", command, "--path", table, "--json", "--now", now];
    args.extend_from_slice(extra);
    json_ok(&args)
}

#[test]
fn hook_flags_and_checkout_alias_follow_the_session_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let table = path_arg(&dir.path().join("presence.json"));
    let started = presence_json(
        &table,
        "checkin",
        "1000",
        &[
            "--session",
            "alpha",
            "--session-start",
            "--pid",
            "4242",
            "--activity",
            "busy",
            "--activity-ts",
            "999.5",
        ],
    );
    assert_eq!(started["written"], true);
    assert_eq!(started["agent"]["activity"], "busy");
    assert_eq!(started["agent"]["activity_ts"], 999.5);
    assert_eq!(started["agent"]["pid"], 4242);

    // An empty activity keeps the stored one.
    let kept = presence_json(
        &table,
        "checkin",
        "1001",
        &["--session", "alpha", "--activity", ""],
    );
    assert_eq!(kept["written"], true);

    let listed = presence_json(&table, "list", "1002", &["--all"]);
    assert_eq!(listed["count"], 1);
    let row = &listed["agents"][0];
    assert_eq!(row["session_id"], "alpha");
    assert_eq!(row["activity"], "busy");
    assert_eq!(row["activity_ts"], 999.5);
    assert_eq!(row["pid"], 4242);

    let checkout = presence_json(&table, "checkout", "1003", &["--session", "alpha"]);
    assert_eq!(checkout["removed"], true);

    // A hook that fires after the session ended must not bring it back, even
    // when its own clock reads later than the checkout.
    let late = presence_json(
        &table,
        "checkin",
        "1010",
        &["--session", "alpha", "--activity", "idle", "--pid", "4242"],
    );
    assert_eq!(late["written"], false);
    assert_eq!(late["blocked_by_leave"], true);
    let after_late = presence_json(&table, "list", "1011", &["--all"]);
    assert_eq!(after_late["count"], 0);

    let restarted = presence_json(
        &table,
        "checkin",
        "1020",
        &["--session", "alpha", "--session-start"],
    );
    assert_eq!(restarted["written"], true);
    let after_restart = presence_json(&table, "list", "1021", &["--all"]);
    assert_eq!(after_restart["count"], 1);
    assert_eq!(after_restart["agents"][0]["pid"], Value::Null);
}

#[test]
fn checkin_and_checkout_keep_keys_they_do_not_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("presence.json");
    fs::write(
        &path,
        r#"{
  "agents": {
    "alpha": {"session_id": "alpha", "card": "c-1", "status": "s-1", "first_seen": 900,
              "start_ts": 900, "last_checkin": 1000, "device": "box-a",
              "proc_starttime": 12345, "extra_obj": {"nested": [1, 2]}},
    "beta": {"session_id": "beta", "start_ts": 950, "last_checkin": 1000, "color": "teal"},
    "gamma": {"session_id": "gamma", "start_ts": 950, "last_checkin": 1000, "note": "kept"}
  },
  "ended_sessions": {"omega": 800.5},
  "process_owners": {"4242": ["alpha", 12345]},
  "schema_hint": 3
}"#,
    )
    .unwrap();
    let before: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let table = path_arg(&path);

    let checked = presence_json(
        &table,
        "checkin",
        "1010",
        &["--session", "alpha", "--pid", "4242", "--activity", "idle"],
    );
    assert_eq!(checked["written"], true);
    let left = presence_json(&table, "checkout", "1020", &["--session", "beta"]);
    assert_eq!(left["removed"], true);

    let after: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for key in ["ended_sessions", "process_owners", "schema_hint"] {
        assert_eq!(after[key], before[key], "top-level key {key}");
    }
    assert_eq!(after["agents"]["gamma"], before["agents"]["gamma"]);
    assert!(after["agents"].get("beta").is_none());
    let alpha_before = before["agents"]["alpha"].as_object().unwrap();
    let alpha_after = after["agents"]["alpha"].as_object().unwrap();
    for (key, value) in alpha_before {
        if key != "last_checkin" {
            assert_eq!(&alpha_after[key], value, "session field {key}");
        }
    }
    assert_eq!(alpha_after["pid"], 4242);
    assert_eq!(alpha_after["activity"], "idle");
    assert_eq!(alpha_after["activity_ts"], 1010.0);
}

#[test]
fn presence_size_limit_preserves_the_last_readable_table() {
    const LIMIT: usize = 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("presence.json");
    let table = path_arg(&path);

    // Start with the CLI's own valid row, then simulate existing foreign
    // metadata large enough for the next update to reach the byte limit.
    let _ = presence_json(
        &table,
        "checkin",
        "1000",
        &["--session", "alpha", "--status", "idle"],
    );
    let mut seeded: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    seeded["extension_data"] = Value::String(String::new());
    let fixed_bytes = serde_json::to_vec_pretty(&seeded).unwrap().len() + 1;
    seeded["extension_data"] = Value::String("x".repeat(LIMIT - fixed_bytes));
    let mut fixture = serde_json::to_vec_pretty(&seeded).unwrap();
    fixture.push(b'\n');
    fs::write(&path, &fixture).unwrap();

    // Same-width status and timestamp make this a genuine write at exactly 1 MiB.
    let at_limit = presence_json(
        &table,
        "checkin",
        "1001",
        &["--session", "alpha", "--status", "edit"],
    );
    assert_eq!(at_limit["written"], true);
    let accepted = fs::read(&path).unwrap();
    assert_eq!(accepted.len(), LIMIT);
    assert!(accepted != fixture, "the at-limit update did not write");

    // One extra byte must refuse the write instead of poisoning later reads.
    let over_limit = run(&[
        "presence",
        "checkin",
        "--path",
        &table,
        "--json",
        "--now",
        "1002",
        "--session",
        "alpha",
        "--status",
        "edits",
    ]);
    assert_eq!(
        over_limit.status.code(),
        Some(1),
        "{}",
        text(&over_limit.stdout)
    );
    let denied: Value = serde_json::from_slice(&over_limit.stdout).unwrap();
    assert_eq!(
        denied,
        serde_json::json!({
            "status": "error",
            "error": {"code": "store_full", "message": "presence table size limit exceeded"}
        })
    );
    assert!(text(&over_limit.stderr).contains("store_full"));
    assert!(
        fs::read(&path).unwrap() == accepted,
        "refused write changed the table"
    );

    let listed = presence_json(&table, "list", "1003", &[]);
    assert_eq!(listed["count"], 1);
    assert_eq!(listed["agents"][0]["status"], "edit");
    assert_eq!(listed["agents"][0]["last_checkin"], 1001.0);
}

#[test]
fn unknown_activity_is_a_usage_error_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("presence.json");
    let table = path_arg(&path);
    let output = run(&[
        "presence",
        "checkin",
        "--path",
        &table,
        "--session",
        "alpha",
        "--activity",
        "working",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("expected busy, idle"));
    assert!(!path.exists());
}
