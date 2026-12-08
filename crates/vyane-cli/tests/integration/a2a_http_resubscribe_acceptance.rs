//! Loopback acceptance tests for `vyane a2a http-resubscribe`.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use assert_cmd::Command;
use futures::StreamExt as _;
use serde_json::Value;
use tempfile::TempDir;
use vyane_protocol::{
    A2aHttpServer, A2aHttpServerConfig, A2aStreamEvent, A2aStreamEventSource, A2aTaskError,
    A2aTaskHandler, AgentCapabilities, AgentCard, Artifact, Part, Task, TaskArtifactUpdateEvent,
    TaskGetParams, TaskIdParams, TaskSendParams, TaskState, TaskStatus, TaskStatusUpdateEvent,
};

const BEARER_ENV: &str = "VYANE_TEST_A2A_BEARER";

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_serve(dir: &TempDir, secret: &str) -> (ChildGuard, String, mpsc::Receiver<String>) {
    let mut cmd = StdCommand::new(assert_cmd::cargo::cargo_bin("vyane"));
    cmd.env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .env_remove("VYANE_RULES_MANIFEST")
        .env("VYANE_DATA_DIR", dir.path().join("data"))
        .current_dir(dir.path())
        .env(BEARER_ENV, secret)
        .args([
            "a2a",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--bearer-env",
            BEARER_ENV,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn vyane a2a serve");
    let stderr = child.stderr.take().expect("stderr pipe");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let guard = ChildGuard { child };
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                if let Some(url) = line.strip_prefix("vyane a2a HTTP listening on ") {
                    return (guard, url.trim().to_owned(), rx);
                }
                seen.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("vyane a2a serve exited before listening; stderr={seen:?}");
            }
        }
    }
    panic!("timed out waiting for vyane a2a serve banner; stderr={seen:?}");
}

fn run_a2a(dir: &TempDir, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .env_remove("VYANE_RULES_MANIFEST")
        .env("VYANE_DATA_DIR", dir.path().join("data"))
        .current_dir(dir.path())
        .timeout(Duration::from_secs(20))
        .args(args);
    for name in [
        BEARER_ENV,
        "VYANE_TEST_A2A_WRONG",
        "VYANE_TEST_A2A_MISSING",
        "VYANE_TEST_A2A_DECOY",
    ] {
        command.env_remove(name);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command.output().expect("run vyane a2a");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn assert_secret_absent(secret: &str, stdout: &str, stderr: &str) {
    assert!(!stdout.contains(secret), "stdout leaked secret: {stdout}");
    assert!(!stderr.contains(secret), "stderr leaked secret: {stderr}");
}

fn resubscribe_base<'a>(url: &'a str, id: &'a str) -> Vec<&'a str> {
    vec![
        "a2a",
        "http-resubscribe",
        "--url",
        url,
        "--bearer-env",
        BEARER_ENV,
        "--id",
        id,
        "--timeout-seconds",
        "5",
    ]
}

/// Handler whose resubscribe replays an artifact then a final status, or
/// (for `task-open`) a status that never turns final.
struct ReplayHandler;

impl A2aTaskHandler for ReplayHandler {
    fn send_task(&self, _params: TaskSendParams) -> Result<Task, A2aTaskError> {
        Err(A2aTaskError::Internal)
    }

    fn get_task(&self, _params: TaskGetParams) -> Result<Task, A2aTaskError> {
        Err(A2aTaskError::NotFound)
    }

    fn cancel_task(&self, _params: TaskIdParams) -> Result<Task, A2aTaskError> {
        Err(A2aTaskError::NotCancelable)
    }

    fn resubscribe_task(&self, params: TaskIdParams) -> Result<A2aStreamEventSource, A2aTaskError> {
        let id = params.id;
        if id == "task-missing" {
            return Err(A2aTaskError::NotFound);
        }
        let status = |state, is_final| {
            Ok(A2aStreamEvent::Status(TaskStatusUpdateEvent {
                id: id.clone(),
                status: TaskStatus {
                    state,
                    message: None,
                    timestamp: None,
                },
                is_final,
                metadata: None,
            }))
        };
        let events = if id == "task-open" {
            vec![status(TaskState::Working, false)]
        } else {
            vec![
                Ok(A2aStreamEvent::Artifact(TaskArtifactUpdateEvent {
                    id: id.clone(),
                    artifact: Artifact {
                        name: Some("answer".to_string()),
                        description: None,
                        parts: vec![Part::Text {
                            text: "resumed-chunk".to_string(),
                        }],
                        index: Some(0),
                        append: None,
                        last_chunk: Some(true),
                        metadata: None,
                    },
                    metadata: None,
                })),
                status(TaskState::Completed, true),
            ]
        };
        Ok(futures::stream::iter(events).boxed())
    }
}

fn replay_card() -> AgentCard {
    AgentCard {
        name: "resubscribe-agent".to_string(),
        description: "Local A2A resubscribe test agent".to_string(),
        url: String::new(),
        version: "0.1.0".to_string(),
        capabilities: AgentCapabilities {
            streaming: true,
            push_notifications: false,
            state_transition_history: false,
        },
        skills: Vec::new(),
        provider: None,
        documentation_url: None,
        authentication: None,
        default_input_modes: Vec::new(),
        default_output_modes: Vec::new(),
    }
}

async fn bind_replay(secret: &str) -> A2aHttpServer {
    let handler: Arc<dyn A2aTaskHandler> = Arc::new(ReplayHandler);
    let config = A2aHttpServerConfig::new("127.0.0.1:0".parse().unwrap(), secret, replay_card())
        .unwrap()
        .with_handler(handler);
    A2aHttpServer::bind(config).await.unwrap()
}

#[test]
fn a2a_http_resubscribe_replays_a_task_from_serve_and_rejects_bad_auth() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-resub-5c4d";
    let wrong = "vyane-test-a2a-wrong-resub-7e8f";
    let (mut guard, rpc_url, stderr_rx) = spawn_serve(&dir, secret);

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-send",
            "--http",
            &rpc_url,
            "--bearer-env",
            BEARER_ENV,
            "--id",
            "task-resub",
            "--text",
            "hello-resub",
            "--timeout-seconds",
            "5",
            "--json",
        ],
        &[(BEARER_ENV, secret)],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);

    let mut json_args = resubscribe_base(&rpc_url, "task-resub");
    json_args.push("--json");
    let (code, stdout, stderr) = run_a2a(&dir, &json_args, &[(BEARER_ENV, secret)]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let lines: Vec<_> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    let event: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(event["status"], "event");
    assert_eq!(event["type"], "status");
    assert_eq!(event["id"], "task-resub");
    assert_eq!(event["state"], "submitted");
    assert_eq!(event["final"], true);

    let human = resubscribe_base(&rpc_url, "task-resub");
    let (code, stdout, stderr) = run_a2a(&dir, &human, &[(BEARER_ENV, secret)]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    assert_eq!(stdout, "task-resub submitted final\n");

    let mut unknown = resubscribe_base(&rpc_url, "task-never-sent");
    unknown.push("--json");
    let (code, stdout, stderr) = run_a2a(&dir, &unknown, &[(BEARER_ENV, secret)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let error: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(error["status"], "error");

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-resubscribe",
            "--http",
            &rpc_url,
            "--bearer-env",
            "VYANE_TEST_A2A_WRONG",
            "--id",
            "task-resub",
            "--timeout-seconds",
            "5",
            "--json",
        ],
        &[("VYANE_TEST_A2A_WRONG", wrong)],
    );
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("401"), "{combined}");
    assert_secret_absent(secret, &stdout, &stderr);
    assert_secret_absent(wrong, &stdout, &stderr);

    let _ = guard.child.kill();
    let _ = guard.child.wait();
    while let Ok(line) = stderr_rx.try_recv() {
        assert!(
            !line.contains(secret) && !line.contains(wrong),
            "server stderr leaked a token: {line}"
        );
    }
}

#[test]
fn a2a_http_resubscribe_fails_closed_without_printing_bearer_material() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-resub-closed";
    let pasted = "sk-live-8e7d6c5b4a3f2e1d0c9b";
    let canary = "canary-resub-bearer-token-4b2a";

    let mut missing = resubscribe_base("http://127.0.0.1:9/", "task-1");
    missing[5] = "VYANE_TEST_A2A_MISSING";
    missing.push("--json");
    let (code, stdout, stderr) = run_a2a(&dir, &missing, &[]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("VYANE_TEST_A2A_MISSING"), "{combined}");
    assert!(combined.contains("not set"), "{combined}");

    let mut pasted_args = resubscribe_base("http://127.0.0.1:9/", "task-1");
    pasted_args[5] = pasted;
    pasted_args.push("--json");
    let (code, stdout, stderr) = run_a2a(&dir, &pasted_args, &[("VYANE_TEST_A2A_DECOY", secret)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("invalid"), "{combined}");
    assert_secret_absent(pasted, &stdout, &stderr);
    assert_secret_absent(secret, &stdout, &stderr);
    assert!(!combined.contains("sk-"), "{combined}");

    let mut raw = resubscribe_base("http://127.0.0.1:9/", "task-1");
    raw.extend(["--bearer", canary, "--json"]);
    let (code, stdout, stderr) = run_a2a(&dir, &raw, &[(BEARER_ENV, secret)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("raw token arguments are rejected"),
        "{combined}"
    );
    assert_secret_absent(canary, &stdout, &stderr);
    assert_secret_absent(secret, &stdout, &stderr);

    let mut remote = resubscribe_base("http://example.com/", "task-1");
    remote.push("--json");
    let (code, stdout, stderr) = run_a2a(&dir, &remote, &[(BEARER_ENV, secret)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    assert!(
        !format!("{stdout}{stderr}").contains("transport"),
        "{stdout}{stderr}"
    );
    assert_secret_absent(secret, &stdout, &stderr);
}

#[test]
fn a2a_http_resubscribe_rejects_stream_caps_before_any_connection() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-resub-cap";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let cases: &[(&[&str], &str)] = &[
        (&["--max-events", "0"], "zero events"),
        (&["--max-events", "65537"], "event ceiling"),
        (&["--max-event-bytes", "0"], "zero event bytes"),
        (&["--max-event-bytes", "200001"], "event byte ceiling"),
        (&["--max-total-bytes", "0"], "zero total"),
        (&["--max-total-bytes", "67108865"], "total ceiling"),
        (
            &["--max-event-bytes", "100", "--max-total-bytes", "50"],
            "event larger than total",
        ),
    ];
    for (extra, label) in cases {
        let mut args = resubscribe_base(&url, "task-1");
        args.push("--json");
        args.extend_from_slice(extra);
        let (code, stdout, stderr) = run_a2a(&dir, &args, &[(BEARER_ENV, secret)]);
        assert_eq!(code, 2, "{label}: stdout={stdout} stderr={stderr}");
        let combined = format!("{stdout}{stderr}");
        assert!(
            combined.contains("within the protocol limit"),
            "{label}: {combined}"
        );
        assert!(!combined.contains("transport"), "{label}: {combined}");
        assert_secret_absent(secret, &stdout, &stderr);
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok((stream, _)) => {
                drop(stream);
                panic!("{label}: stream cap check opened a connection");
            }
            Err(error) => panic!("{label}: unexpected accept error: {error}"),
        }
    }
}

#[tokio::test]
async fn a2a_http_resubscribe_streams_events_and_enforces_caps() {
    let secret = "vyane-test-a2a-bearer-resub-replay".to_string();
    let server = bind_replay(&secret).await;
    let url = server.rpc_url();
    let dir = common::private_tempdir();
    let secret_for_cli = secret.clone();
    let runs = tokio::task::spawn_blocking(move || {
        let env = [(BEARER_ENV, secret_for_cli.as_str())];
        let mut json = resubscribe_base(&url, "task-art");
        json.push("--json");
        let human = resubscribe_base(&url, "task-art");
        let mut cap = resubscribe_base(&url, "task-art");
        cap.extend(["--max-events", "1"]);
        let mut open = resubscribe_base(&url, "task-open");
        open.push("--json");
        let mut missing = resubscribe_base(&url, "task-missing");
        missing.push("--json");
        [json, human, cap, open, missing].map(|args| run_a2a(&dir, &args, &env))
    })
    .await
    .unwrap();
    for (_, stdout, stderr) in &runs {
        assert_secret_absent(&secret, stdout, stderr);
    }
    let [json, human, cap, open, missing] = runs;

    let (code, stdout, stderr) = json;
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let lines: Vec<_> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    let artifact: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(artifact["status"], "event");
    assert_eq!(artifact["type"], "artifact");
    assert_eq!(artifact["id"], "task-art");
    assert_eq!(artifact["name"], "answer");
    assert_eq!(artifact["index"], 0);
    assert_eq!(artifact["text"], "resumed-chunk");
    let status: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(status["type"], "status");
    assert_eq!(status["state"], "completed");
    assert_eq!(status["final"], true);

    let (code, stdout, stderr) = human;
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_eq!(
        stdout,
        "task-art artifact answer\ntask-art completed final\n"
    );

    let (code, stdout, stderr) = cap;
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("byte limit"), "{combined}");
    assert!(!combined.contains("completed"), "{combined}");

    let (code, stdout, stderr) = open;
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let lines: Vec<_> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    let working: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(working["state"], "working");
    assert_eq!(working["final"], false);
    let error: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(error["status"], "error");

    let (code, stdout, stderr) = missing;
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let error: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(error["status"], "error");

    server.shutdown().await.unwrap();
}
