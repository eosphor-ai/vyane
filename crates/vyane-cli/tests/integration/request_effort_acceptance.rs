//! `--effort` on `dispatch` and `broadcast`, and the `vyane mcp` background
//! task tools, driven through the real binary.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use assert_cmd::Command;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use vyane_task::{NewTask, SqliteTaskStore, TaskKind, TaskOrigin, TaskStore};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn vyane(dir: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env("VYANE_DATA_DIR", dir.join("vyane-data"))
        .env("VYANE_CLI_TEST_KEY", "test-key")
        .env("HOME", dir.join("home"))
        .env("USERPROFILE", dir.join("home"))
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .env_remove("VYANE_RULES_MANIFEST")
        .env_remove("RUST_LOG")
        .current_dir(dir)
        .timeout(Duration::from_secs(30));
    command
}

fn output_text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn assert_exit_2(output: &Output, needle: &str) {
    let (stdout, stderr) = output_text(output);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(stderr.contains(needle), "stderr missing {needle}: {stderr}");
}

fn direct_config(dir: &Path, server: &MockServer) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(
        &path,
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
model = "review-model"
tier = "economy"

[profiles.review.params]
effort = "low"

[profiles.second]
provider = "test"
protocol = "openai_chat"
harness = "none"
model = "second-model"
tier = "economy"
"#,
            server.uri()
        ),
    )
    .unwrap();
    path
}

async fn mount_ok_chat(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-effort-test",
            "object": "chat.completion",
            "model": "test-model",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "ok" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4 }
        })))
        .mount(server)
        .await;
}

/// `(model, reasoning_effort)` of every chat request the mock received.
async fn sent_efforts(server: &MockServer) -> Vec<(String, Value)> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            (
                body["model"].as_str().unwrap().to_owned(),
                body["reasoning_effort"].clone(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_effort_overrides_profile_defaults_on_the_wire() {
    let server = MockServer::start().await;
    mount_ok_chat(&server).await;
    let dir = common::private_tempdir();
    let config = direct_config(dir.path(), &server);
    let run = |args: &[&str]| {
        let output = vyane(dir.path())
            .arg("--config")
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        let (stdout, stderr) = output_text(&output);
        assert!(
            output.status.success(),
            "{args:?}: stdout={stdout} stderr={stderr}"
        );
        stdout
    };

    run(&["dispatch", "--target", "review", "hello"]);
    let explicit = run(&[
        "dispatch", "--target", "review", "--effort", "high", "--json", "hello",
    ]);
    let explicit: Value = serde_json::from_str(&explicit).unwrap();
    // The level the leg actually ran with is in the result's record.
    assert_eq!(
        explicit["record"]["labels"]["routing.applied_effort"], "high",
        "{explicit}"
    );
    run(&[
        "broadcast",
        "--targets",
        "review,second",
        "--effort",
        "medium",
        "hello",
    ]);
    let auto = run(&[
        "dispatch",
        "--target",
        "auto",
        "--label",
        "candidates=second",
        "--effort",
        "xhigh",
        "--json",
        "hello",
    ]);
    let auto: Value = serde_json::from_str(&auto).unwrap();
    assert_eq!(
        auto["record"]["labels"]["routing.effort"], "xhigh",
        "{auto}"
    );
    assert_eq!(
        auto["record"]["labels"]["routing.applied_effort"], "xhigh",
        "{auto}"
    );

    let mut sent = sent_efforts(&server).await;
    // Broadcast legs run concurrently; order the two of them.
    sent[2..4].sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        sent,
        [
            ("review-model".to_owned(), json!("low")),
            ("review-model".to_owned(), json!("high")),
            ("review-model".to_owned(), json!("medium")),
            ("second-model".to_owned(), json!("medium")),
            ("second-model".to_owned(), json!("xhigh")),
        ]
    );

    let invalid = vyane(dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch", "--target", "review", "--effort", "turbo", "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(
        &invalid,
        "effort must be one of low, medium, high, xhigh, max",
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 5);
}

fn harness_config(dir: &Path) -> PathBuf {
    let path = dir.join("harness.toml");
    fs::write(
        &path,
        r#"
[providers.example]
base_url = "https://example.invalid"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "test-model"

[profiles.agy-only]
provider = "example"
protocol = "openai_chat"
harness = "agy"
model = "test-model"

[profiles.cursor]
provider = "example"
protocol = "openai_chat"
harness = "cursor-cli"
model = "test-model"
"#,
    )
    .unwrap();
    path
}

/// Fake `agy` and `cursor-agent` binaries that leave a marker when started.
fn install_markers(dir: &Path) -> (PathBuf, PathBuf) {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = dir.join("harness-spawned");
    let marker_text = marker.display().to_string();
    assert!(!marker_text.contains('"') && !marker_text.contains('\n'));
    for name in ["agy", "cursor-agent"] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let program = bin.join(name);
            fs::write(
                &program,
                format!("#!/bin/sh\nprintf spawned > \"{marker_text}\"\n"),
            )
            .unwrap();
            let mut permissions = fs::metadata(&program).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&program, permissions).unwrap();
        }
        #[cfg(windows)]
        fs::write(
            bin.join(format!("{name}.cmd")),
            format!("@echo off\r\necho spawned>\"{marker_text}\"\r\n"),
        )
        .unwrap();
    }
    (bin, marker)
}

fn prepend_path(command: &mut Command, bin: &Path) {
    let mut path = bin.as_os_str().to_owned();
    path.push(if cfg!(windows) { ";" } else { ":" });
    if let Some(existing) = std::env::var_os("PATH") {
        path.push(existing);
    }
    command.env("PATH", path);
}

#[test]
fn single_named_harness_refuses_an_unmappable_effort_before_spawn() {
    let dir = common::private_tempdir();
    let config = harness_config(dir.path());
    let (bin, marker) = install_markers(dir.path());

    for (target, effort, levels) in [
        ("agy-only", "xhigh", "low, medium, high"),
        ("cursor", "high", "none; it maps no effort level"),
    ] {
        let mut command = vyane(dir.path());
        prepend_path(&mut command, &bin);
        let output = command
            .arg("--config")
            .arg(&config)
            .args([
                "dispatch",
                "--target",
                target,
                "--allow-explicit-harness",
                "--effort",
                effort,
                "hello",
            ])
            .output()
            .unwrap();
        let harness = if target == "cursor" {
            "cursor-cli"
        } else {
            "agy"
        };
        assert_exit_2(
            &output,
            &format!(
                "harness `{harness}` does not support effort `{effort}` (supported levels: {levels})"
            ),
        );
        // An explicit request level is not a profile setting.
        let (_, stderr) = output_text(&output);
        assert!(
            stderr.contains("for this request") || stderr.contains("without an effort level"),
            "{stderr}"
        );
        assert!(!stderr.contains("profile params"), "{stderr}");
        assert!(!marker.exists(), "{target}: refusal must not spawn");
        assert!(
            !dir.path().join("vyane-data").exists(),
            "{target}: refusal must not open storage"
        );
    }
}

/// `--effort` composes with a standard-input task and the `-p/-m` and
/// `--profile` target spellings. A `-p P -m M` selector is always a direct
/// HTTP target, so it carries any level onto the wire; a CLI harness is only
/// reachable through a profile, where the single-target refusal applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_effort_composes_with_stdin_and_target_shortcuts() {
    const TASK: &str = "EFFORT-STDIN-TASK-7c41";
    let server = MockServer::start().await;
    mount_ok_chat(&server).await;
    let dir = common::private_tempdir();
    let config = direct_config(dir.path(), &server);

    let output = vyane(dir.path())
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "-p",
            "test",
            "-m",
            "piped-model",
            "--effort",
            "xhigh",
        ])
        .write_stdin(format!("{TASK}\n"))
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(String::from_utf8_lossy(&requests[0].body).contains(TASK));
    assert_eq!(
        sent_efforts(&server).await,
        [("piped-model".to_owned(), json!("xhigh"))]
    );

    let harness_dir = common::private_tempdir();
    let harness = harness_config(harness_dir.path());
    let (bin, marker) = install_markers(harness_dir.path());
    let mut command = vyane(harness_dir.path());
    prepend_path(&mut command, &bin);
    let refused = command
        .arg("--config")
        .arg(&harness)
        .args([
            "dispatch",
            "--profile",
            "cursor",
            "--allow-explicit-harness",
            "--effort",
            "high",
        ])
        .write_stdin(format!("{TASK}\n"))
        .output()
        .unwrap();
    assert_exit_2(
        &refused,
        "harness `cursor-cli` does not support effort `high` (supported levels: none; it maps no effort level)",
    );
    assert!(!output_text(&refused).1.contains(TASK));
    assert!(!marker.exists(), "refusal must not spawn");
    assert!(!harness_dir.path().join("vyane-data").exists());
}

fn seed_tasks(data_dir: &Path) -> (String, String, String) {
    fs::create_dir_all(data_dir).unwrap();
    let store = SqliteTaskStore::open(data_dir.join("tasks.sqlite3")).unwrap();
    let new = |origin| NewTask {
        id: uuid::Uuid::now_v7().to_string(),
        kind: TaskKind::Dispatch,
        origin,
        task_digest: "0123456789abcdef".into(),
        target_key: "review".into(),
        created_at: chrono::Utc::now(),
    };
    let own = store.create("local", new(TaskOrigin::CliDetached)).unwrap();
    let foreign = store
        .create("another-owner", new(TaskOrigin::CliDetached))
        .unwrap();
    let rest = store.create("local", new(TaskOrigin::RestAsync)).unwrap();
    (own.id, foreign.id, rest.id)
}

async fn mcp_call(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    name: &str,
    arguments: Value,
) -> Value {
    let result = tokio::time::timeout(
        Duration::from_secs(30),
        client.call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(arguments.as_object().unwrap().clone()),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let wire = serde_json::to_value(result).unwrap();
    serde_json::from_str(wire["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_task_tools_are_owner_scoped_and_cancel_through_the_cli_path() {
    let dir = common::private_tempdir();
    let data_dir = dir.path().join("vyane-data");
    let (own, foreign, rest) = seed_tasks(&data_dir);
    // A submitted detached task always has its private task directory.
    fs::create_dir_all(data_dir.join("tasks").join(&own)).unwrap();
    let config = dir.path().join("empty.toml");
    fs::write(&config, "").unwrap();

    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_vyane"));
    command
        .env("VYANE_DATA_DIR", &data_dir)
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env_remove("RUST_LOG")
        .current_dir(dir.path())
        .arg("--config")
        .arg(&config)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stdin = child.stdin.take().unwrap();
    let client = tokio::time::timeout(
        Duration::from_secs(10),
        <() as rmcp::ServiceExt<rmcp::RoleClient>>::serve((), (stdout, stdin)),
    )
    .await
    .unwrap()
    .unwrap();

    let names = client
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 19, "{names:?}");
    for name in ["vyane_task_list", "vyane_task_status", "vyane_task_cancel"] {
        assert!(names.iter().any(|candidate| candidate == name), "{name}");
    }

    let listed = mcp_call(&client, "vyane_task_list", json!({})).await;
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{listed}");
    assert_eq!(items[0]["id"], own.as_str());
    assert_eq!(items[0]["state"], "queued");
    assert_eq!(items[0]["target"], "review");
    for absent in ["owner", "controller", "origin", "kind"] {
        assert!(items[0].get(absent).is_none(), "{absent}: {listed}");
    }
    assert_eq!(listed["truncated"], false, "{listed}");

    // A bounded page is newest first and says when older tasks exist; the
    // foreign and REST rows seeded alongside never count toward it.
    let (newer, _, _) = seed_tasks(&data_dir);
    let page = mcp_call(&client, "vyane_task_list", json!({ "limit": 1 })).await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["items"][0]["id"], newer.as_str(), "{page}");
    assert_eq!(page["truncated"], true, "{page}");
    let both = mcp_call(&client, "vyane_task_list", json!({ "limit": 2 })).await;
    assert_eq!(both["items"][1]["id"], own.as_str(), "{both}");
    assert_eq!(both["truncated"], false, "{both}");

    for other in [&foreign, &rest] {
        for tool in ["vyane_task_status", "vyane_task_cancel"] {
            let refused = mcp_call(&client, tool, json!({ "id": other })).await;
            assert_eq!(refused["error"]["code"], "not_found", "{tool}: {refused}");
        }
    }

    let status = mcp_call(&client, "vyane_task_status", json!({ "id": own })).await;
    assert_eq!(status["task"]["state"], "queued", "{status}");

    let cancelled = mcp_call(&client, "vyane_task_cancel", json!({ "id": own })).await;
    assert_eq!(cancelled["confirmed"], true, "{cancelled}");
    assert_eq!(cancelled["task"]["state"], "cancelled", "{cancelled}");
    let again = mcp_call(&client, "vyane_task_cancel", json!({ "id": own })).await;
    assert_eq!(again["confirmed"], true, "{again}");
    assert_eq!(again["task"]["state"], "cancelled", "{again}");

    client.cancel().await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success(), "MCP child failed: {status}");

    // Foreign and REST rows were never touched.
    let store = SqliteTaskStore::open(data_dir.join("tasks.sqlite3")).unwrap();
    assert_eq!(
        store
            .get("another-owner", &foreign)
            .unwrap()
            .unwrap()
            .state
            .to_string(),
        "queued"
    );
    assert_eq!(
        store
            .get("local", &rest)
            .unwrap()
            .unwrap()
            .state
            .to_string(),
        "queued"
    );
}
