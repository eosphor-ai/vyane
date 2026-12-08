//! Loopback acceptance tests for `vyane a2a http-subscribe`.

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

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn isolated(command: &mut StdCommand, dir: &TempDir) {
    command
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .env_remove("VYANE_RULES_MANIFEST")
        .env("VYANE_DATA_DIR", dir.path().join("data"))
        .current_dir(dir.path());
}

fn spawn_serve(dir: &TempDir, secret: &str) -> (ChildGuard, String, mpsc::Receiver<String>) {
    let mut cmd = StdCommand::new(assert_cmd::cargo::cargo_bin("vyane"));
    isolated(&mut cmd, dir);
    cmd.env("VYANE_TEST_A2A_BEARER", secret)
        .args([
            "a2a",
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--bearer-env",
            "VYANE_TEST_A2A_BEARER",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn vyane a2a serve");
    let stderr = child.stderr.take().expect("stderr pipe");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let guard = ChildGuard::new(child);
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
        "VYANE_TEST_A2A_BEARER",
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

fn subscribe_base<'a>(url: &'a str, id: &'a str, text: &'a str) -> Vec<&'a str> {
    vec![
        "a2a",
        "http-subscribe",
        "--http",
        url,
        "--bearer-env",
        "VYANE_TEST_A2A_BEARER",
        "--id",
        id,
        "--text",
        text,
        "--timeout-seconds",
        "5",
    ]
}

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

    fn send_task_subscribe(
        &self,
        params: TaskSendParams,
    ) -> Result<A2aStreamEventSource, A2aTaskError> {
        let id = params.id;
        let events = vec![
            Ok(A2aStreamEvent::Artifact(TaskArtifactUpdateEvent {
                id: id.clone(),
                artifact: Artifact {
                    name: Some("answer".to_string()),
                    description: None,
                    parts: vec![Part::Text {
                        text: "hello-chunk".to_string(),
                    }],
                    index: Some(0),
                    append: None,
                    last_chunk: Some(true),
                    metadata: None,
                },
                metadata: None,
            })),
            Ok(A2aStreamEvent::Status(TaskStatusUpdateEvent {
                id,
                status: TaskStatus {
                    state: TaskState::Completed,
                    message: None,
                    timestamp: None,
                },
                is_final: true,
                metadata: None,
            })),
        ];
        Ok(futures::stream::iter(events).boxed())
    }
}

fn replay_card() -> AgentCard {
    AgentCard {
        name: "stream-agent".to_string(),
        description: "Local A2A streaming test agent".to_string(),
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
fn a2a_http_subscribe_streams_against_serve_and_rejects_bad_auth() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-9f8e7d6c";
    let wrong = "vyane-test-a2a-wrong-token-1a2b";
    let (mut guard, rpc_url, stderr_rx) = spawn_serve(&dir, secret);

    let mut args = subscribe_base(&rpc_url, "task-sub", "hello-stream");
    args.extend(["--session-id", "sess-1", "--history-length", "4", "--json"]);
    let (code, stdout, stderr) = run_a2a(&dir, &args, &[("VYANE_TEST_A2A_BEARER", secret)]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let lines: Vec<_> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    let event: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(event["status"], "event");
    assert_eq!(event["type"], "status");
    assert_eq!(event["id"], "task-sub");
    assert_eq!(event["state"], "submitted");
    assert_eq!(event["final"], true);
    assert!(!stdout.contains(secret), "{stdout}");

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-get",
            "--http",
            &rpc_url,
            "--bearer-env",
            "VYANE_TEST_A2A_BEARER",
            "--id",
            "task-sub",
            "--history-length",
            "4",
            "--timeout-seconds",
            "5",
            "--json",
        ],
        &[("VYANE_TEST_A2A_BEARER", secret)],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let fetched: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(fetched["task"]["sessionId"], "sess-1");
    assert_eq!(
        fetched["task"]["history"][0]["parts"][0]["text"],
        "hello-stream"
    );

    let human = subscribe_base(&rpc_url, "task-human", "hello-human");
    let (code, stdout, stderr) = run_a2a(&dir, &human, &[("VYANE_TEST_A2A_BEARER", secret)]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    assert_eq!(stdout, "task-human submitted final\n");

    let mut one = subscribe_base(&rpc_url, "task-one", "hello-one");
    one.extend(["--max-events", "1", "--json"]);
    let (code, stdout, stderr) = run_a2a(&dir, &one, &[("VYANE_TEST_A2A_BEARER", secret)]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let capped: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(capped["state"], "submitted");
    assert_eq!(capped["final"], true);

    let mut tight = subscribe_base(&rpc_url, "task-cap", "hello-cap");
    tight.extend([
        "--max-events",
        "4",
        "--max-event-bytes",
        "64",
        "--max-total-bytes",
        "64",
        "--json",
    ]);
    let (code, stdout, stderr) = run_a2a(&dir, &tight, &[("VYANE_TEST_A2A_BEARER", secret)]);
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    assert_secret_absent(secret, &stdout, &stderr);
    let breach: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(breach["status"], "error");
    assert!(
        breach["error"]
            .as_str()
            .unwrap_or("")
            .contains("byte limit"),
        "{stdout}"
    );
    assert!(!stdout.contains("submitted"), "{stdout}");

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-subscribe",
            "--http",
            &rpc_url,
            "--bearer-env",
            "VYANE_TEST_A2A_WRONG",
            "--id",
            "task-denied",
            "--text",
            "nope",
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
fn a2a_http_subscribe_fails_closed_without_printing_bearer_material() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-closed-42";
    let pasted = "sk-live-4f9a8b7c6d5e4f3a2b1c";
    let canary = "canary-bearer-token-9f3a";

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-subscribe",
            "--http",
            "http://127.0.0.1:9/",
            "--bearer-env",
            "VYANE_TEST_A2A_MISSING",
            "--id",
            "task-1",
            "--text",
            "hello",
            "--json",
        ],
        &[],
    );
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("VYANE_TEST_A2A_MISSING"), "{combined}");
    assert!(combined.contains("not set"), "{combined}");
    assert_secret_absent(secret, &stdout, &stderr);

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-subscribe",
            "--http",
            "http://127.0.0.1:9/",
            "--bearer-env",
            pasted,
            "--id",
            "task-1",
            "--text",
            "hello",
            "--json",
        ],
        &[("VYANE_TEST_A2A_DECOY", secret)],
    );
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(combined.contains("invalid"), "{combined}");
    assert_secret_absent(pasted, &stdout, &stderr);
    assert_secret_absent(secret, &stdout, &stderr);
    assert!(!combined.contains("sk-"), "{combined}");

    let (code, stdout, stderr) = run_a2a(
        &dir,
        &[
            "a2a",
            "http-subscribe",
            "--http",
            "http://127.0.0.1:9/",
            "--bearer-env",
            "VYANE_TEST_A2A_BEARER",
            "--bearer",
            canary,
            "--id",
            "task-1",
            "--text",
            "hello",
            "--json",
        ],
        &[("VYANE_TEST_A2A_BEARER", secret)],
    );
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("raw token arguments are rejected"),
        "{combined}"
    );
    assert_secret_absent(canary, &stdout, &stderr);
    assert_secret_absent(secret, &stdout, &stderr);
}

#[test]
fn a2a_http_subscribe_rejects_stream_caps_before_any_connection() {
    let dir = common::private_tempdir();
    let secret = "vyane-test-a2a-bearer-cap-91";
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
        let mut args = subscribe_base(&url, "task-1", "hello");
        args.extend(["--json"]);
        args.extend_from_slice(extra);
        let (code, stdout, stderr) = run_a2a(&dir, &args, &[("VYANE_TEST_A2A_BEARER", secret)]);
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
async fn a2a_http_subscribe_max_events_breach_fails_closed() {
    let secret = "vyane-test-a2a-bearer-events-17".to_string();
    let server = bind_replay(&secret).await;
    let url = server.rpc_url();
    let dir = common::private_tempdir();
    let secret_for_cli = secret.clone();
    let url_for_cli = url.clone();
    let (
        json_code,
        json_out,
        json_err,
        human_code,
        human_out,
        human_err,
        cap_code,
        cap_out,
        cap_err,
    ) = tokio::task::spawn_blocking(move || {
        let mut json_args = subscribe_base(&url_for_cli, "task-art", "hello-art");
        json_args.extend(["--json"]);
        let json = run_a2a(
            &dir,
            &json_args,
            &[("VYANE_TEST_A2A_BEARER", secret_for_cli.as_str())],
        );
        let human_args = subscribe_base(&url_for_cli, "task-art", "hello-art");
        let human = run_a2a(
            &dir,
            &human_args,
            &[("VYANE_TEST_A2A_BEARER", secret_for_cli.as_str())],
        );
        let mut cap_args = subscribe_base(&url_for_cli, "task-art", "hello-art");
        cap_args.extend(["--max-events", "1"]);
        let cap = run_a2a(
            &dir,
            &cap_args,
            &[("VYANE_TEST_A2A_BEARER", secret_for_cli.as_str())],
        );
        (
            json.0, json.1, json.2, human.0, human.1, human.2, cap.0, cap.1, cap.2,
        )
    })
    .await
    .unwrap();

    assert_eq!(json_code, 0, "stdout={json_out} stderr={json_err}");
    assert_secret_absent(&secret, &json_out, &json_err);
    let json_lines: Vec<_> = json_out.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(json_lines.len(), 2, "{json_out}");
    let artifact: Value = serde_json::from_str(json_lines[0]).unwrap();
    assert_eq!(artifact["status"], "event");
    assert_eq!(artifact["type"], "artifact");
    assert_eq!(artifact["id"], "task-art");
    assert_eq!(artifact["name"], "answer");
    assert_eq!(artifact["index"], 0);
    assert_eq!(artifact["text"], "hello-chunk");
    let status: Value = serde_json::from_str(json_lines[1]).unwrap();
    assert_eq!(status["type"], "status");
    assert_eq!(status["state"], "completed");
    assert_eq!(status["final"], true);

    assert_eq!(human_code, 0, "stdout={human_out} stderr={human_err}");
    assert_secret_absent(&secret, &human_out, &human_err);
    assert_eq!(
        human_out,
        "task-art artifact answer\ntask-art completed final\n"
    );

    assert_eq!(cap_code, 2, "stdout={cap_out} stderr={cap_err}");
    let combined = format!("{cap_out}{cap_err}");
    assert!(combined.contains("byte limit"), "{combined}");
    assert!(!combined.contains("completed"), "{combined}");
    assert_secret_absent(&secret, &cap_out, &cap_err);

    server.shutdown().await.unwrap();
}
