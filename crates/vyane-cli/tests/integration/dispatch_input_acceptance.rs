//! Task input from standard input and the `--provider`/`--model`/`--profile`
//! target spellings for `vyane dispatch`, plus standard-input tasks and short
//! flags for `vyane broadcast`.
use crate::common;
use std::fs;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The standard-input task limit (4 MiB), mirrored from the binary.
const STDIN_LIMIT: usize = 4 * 1024 * 1024;

fn vyane() -> Command {
    Command::cargo_bin("vyane").expect("vyane binary")
}

fn config_for(server: &MockServer) -> String {
    format!(
        r#"
        [providers.test]
        base_url = "{uri}"
        api_key_env = "VYANE_CLI_TEST_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "test-model"

        [providers.bare]
        base_url = "{uri}"
        api_key_env = "VYANE_CLI_TEST_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"

        [profiles.review]
        provider = "test"
        protocol = "openai_chat"
        harness = "none"
        model = "review-model"
        "#,
        uri = server.uri()
    )
}

async fn mock_answer(server: &MockServer, answer: &str) {
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-test",
            "model": "test-model",
            "choices": [{
                "message": { "role": "assistant", "content": answer },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 3, "completion_tokens": 2 }
        })))
        .mount(server)
        .await;
}

struct Fixture {
    server: MockServer,
    _config_dir: TempDir,
    data_dir: TempDir,
    config: PathBuf,
}

async fn fixture() -> Fixture {
    let server = MockServer::start().await;
    mock_answer(&server, "piped answer").await;
    let config_dir = common::private_tempdir();
    let data_dir = common::private_tempdir();
    let config = config_dir.path().join("config.toml");
    fs::write(&config, config_for(&server)).expect("write config");
    Fixture {
        server,
        _config_dir: config_dir,
        data_dir,
        config,
    }
}

impl Fixture {
    fn command(&self) -> Command {
        let mut command = vyane();
        command
            .env("VYANE_CLI_TEST_KEY", "sk-test")
            .env("VYANE_DATA_DIR", self.data_dir.path())
            .env_remove("VYANE_RULES_MANIFEST")
            .arg("--config")
            .arg(&self.config)
            .timeout(Duration::from_secs(60));
        command
    }

    /// Run `dispatch --json` with `args` and `stdin`, expecting success, and
    /// return the run record.
    fn dispatch_json(&self, args: &[&str], stdin: &str) -> Value {
        let output = self
            .command()
            .arg("dispatch")
            .args(args)
            .arg("--json")
            .write_stdin(stdin)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let value: Value = serde_json::from_slice(&output).expect("dispatch --json output");
        assert_eq!(value["output"], "piped answer");
        value["record"].clone()
    }

    /// Request bodies the mock target received, as text.
    async fn received_bodies(&self) -> Vec<String> {
        self.server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|request| String::from_utf8_lossy(&request.body).into_owned())
            .collect()
    }

    fn ledger_is_empty(&self) -> bool {
        fs::read_to_string(self.data_dir.path().join("ledger.jsonl"))
            .map(|text| text.trim().is_empty())
            .unwrap_or(true)
    }
}

/// Assert an input error: exit 2, the expected message on stderr, and no run.
async fn assert_rejected(fixture: &Fixture, command: &mut Command, expected: &str) {
    let output = command.assert().code(2).get_output().clone();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "stderr: {stderr}");
    assert!(
        fixture.received_bodies().await.is_empty(),
        "the target was called despite an input error"
    );
    assert!(fixture.ledger_is_empty(), "a run was recorded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdin_task_with_provider_and_model_matches_the_target_spelling() {
    let fixture = fixture().await;
    const CANARY: &str = "STDIN-TASK-CANARY-7c1e";

    let explicit = fixture.dispatch_json(&["--target", "test/test-model", "argv task"], "");
    let sugar = fixture.dispatch_json(&["-p", "test", "-m", "test-model"], CANARY);
    assert_eq!(sugar["target"], explicit["target"]);
    assert_eq!(sugar["target"]["provider"], "test");
    assert_eq!(sugar["target"]["model"], "test-model");

    // The second request carried the task read from standard input.
    let bodies = fixture.received_bodies().await;
    assert_eq!(bodies.len(), 2);
    assert!(!bodies[0].contains(CANARY));
    assert!(bodies[1].contains(CANARY), "body: {}", bodies[1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dash_reads_stdin_and_provider_alone_uses_its_default_model() {
    let fixture = fixture().await;
    let explicit = fixture.dispatch_json(&["--target", "test/test-model", "task"], "");
    let default_model = fixture.dispatch_json(&["-p", "test", "-"], "task from a pipe\n");
    assert_eq!(default_model["target"], explicit["target"]);
    let bodies = fixture.received_bodies().await;
    assert!(
        bodies[1].contains("task from a pipe"),
        "body: {}",
        bodies[1]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_flag_matches_the_profile_selector() {
    let fixture = fixture().await;
    let explicit = fixture.dispatch_json(&["--target", "profile:review", "task"], "");
    let sugar = fixture.dispatch_json(&["--profile", "review", "task"], "");
    assert_eq!(sugar["target"], explicit["target"]);
    assert_eq!(sugar["target"]["model"], "review-model");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_workdir_and_timeout_flags_are_accepted() {
    let fixture = fixture().await;
    let workdir = common::private_tempdir();
    let workdir_arg = workdir.path().to_string_lossy().into_owned();
    fixture.dispatch_json(
        &[
            "--target",
            "review",
            "-w",
            workdir_arg.as_str(),
            "-t",
            "30",
            "task",
        ],
        "",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn target_spellings_conflict_with_exit_two_before_any_run() {
    let fixture = fixture().await;
    for args in [
        &["--target", "review", "-p", "test", "task"][..],
        &["--target", "review", "--profile", "review", "task"],
        &["-p", "test", "--profile", "review", "task"],
        &["-m", "test-model", "task"],
        &["task"],
    ] {
        let output = fixture
            .command()
            .arg("dispatch")
            .args(args)
            .write_stdin("")
            .assert()
            .code(2)
            .get_output()
            .clone();
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(fixture.received_bodies().await.is_empty());
    assert!(fixture.ledger_is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_sugar_errors_are_input_errors() {
    let fixture = fixture().await;
    assert_rejected(
        &fixture,
        fixture.command().args(["dispatch", "-p", "bare", "task"]),
        "has no default_model",
    )
    .await;
    assert_rejected(
        &fixture,
        fixture
            .command()
            .args(["dispatch", "-p", "no-such-provider", "-m", "m", "task"]),
        "no-such-provider",
    )
    .await;
    assert_rejected(
        &fixture,
        fixture
            .command()
            .args(["dispatch", "-p", "test/test-model", "task"]),
        "without `/`",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unusable_stdin_exits_two_without_running() {
    let fixture = fixture().await;
    let cases: [(Vec<u8>, &str); 4] = [
        (Vec::new(), "is empty"),
        (b" \n\t\n".to_vec(), "is empty"),
        (b"bad \xff\xfe bytes".to_vec(), "not valid UTF-8"),
        (vec![b'a'; STDIN_LIMIT + 1], "exceeds 4194304 bytes"),
    ];
    for (stdin, expected) in cases {
        assert_rejected(
            &fixture,
            fixture
                .command()
                .args(["dispatch", "--target", "review"])
                .write_stdin(stdin),
            expected,
        )
        .await;
    }
    // Exactly at the limit is accepted.
    let mut at_limit = "a".repeat(STDIN_LIMIT - 1);
    at_limit.push('\n');
    fixture.dispatch_json(&["--target", "review"], &at_limit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdin_input_error_in_events_mode_is_one_error_event() {
    let fixture = fixture().await;
    let output = fixture
        .command()
        .args(["dispatch", "--target", "review", "--events", "ndjson"])
        .write_stdin("")
        .assert()
        .code(2)
        .get_output()
        .clone();
    let stdout = String::from_utf8(output.stdout).expect("utf-8 events");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("event json"))
        .collect();
    assert_eq!(lines.len(), 1, "stdout: {stdout}");
    assert_eq!(lines[0]["type"], "error");
    assert_eq!(lines[0]["exit_code"], 2);
    assert!(
        lines[0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("is empty"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broadcast_reads_stdin_and_accepts_short_flags() {
    let fixture = fixture().await;
    const CANARY: &str = "BROADCAST-STDIN-CANARY-41d2";
    let workdir = common::private_tempdir();
    let output = fixture
        .command()
        .args(["broadcast", "--targets", "review,test/test-model", "--json"])
        .arg("-w")
        .arg(workdir.path())
        .args(["-t", "30"])
        .write_stdin(CANARY)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let rows: Value = serde_json::from_slice(&output).expect("broadcast json");
    let rows = rows.as_array().expect("broadcast rows");
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["output"], "piped answer", "row: {row}");
    }
    let bodies = fixture.received_bodies().await;
    assert_eq!(bodies.len(), 2);
    assert!(bodies.iter().all(|body| body.contains(CANARY)));

    let fresh = self::fixture().await;
    assert_rejected(
        &fresh,
        fresh
            .command()
            .args(["broadcast", "--targets", "review", "-"])
            .write_stdin(""),
        "is empty",
    )
    .await;
}

/// The exit-2 refusal for a terminal standard input, checked against a real
/// pseudo-terminal. A reverted check would block on the read until the
/// timeout instead of exiting at once.
#[cfg(target_os = "linux")]
#[test]
fn terminal_stdin_exits_two_without_waiting() {
    if std::process::Command::new("script")
        .arg("--version")
        .output()
        .map(|output| !output.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: util-linux `script` is not available");
        return;
    }
    let line = format!(
        "{} dispatch --target review",
        shell_quote(env!("CARGO_BIN_EXE_vyane"))
    );
    let output = std::process::Command::new("timeout")
        .args(["20", "script", "-qec", &line, "/dev/null"])
        .env_remove("VYANE_RULES_MANIFEST")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run script");
    let transcript = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(2), "transcript: {transcript}");
    assert!(
        transcript.contains("standard input is a terminal"),
        "transcript: {transcript}"
    );
}

#[cfg(target_os = "linux")]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// The same refusal against a real Windows console: `Start-Process` gives the
/// child a console for standard input. A reverted check would block reading
/// the console until the wait below gives up.
#[cfg(windows)]
#[test]
fn terminal_stdin_exits_two_without_waiting() {
    let exe = Path::new(env!("CARGO_BIN_EXE_vyane"));
    let script = format!(
        "$p = Start-Process -FilePath {} -ArgumentList 'dispatch','--target','review' -WindowStyle Hidden -PassThru; \
         $null = $p.Handle; \
         if (-not $p.WaitForExit(20000)) {{ $p.Kill(); exit 99 }}; \
         exit $p.ExitCode",
        powershell_quote(exe)
    );
    let status = std::process::Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .env_remove("VYANE_RULES_MANIFEST")
        .stdin(std::process::Stdio::null())
        .status()
        .expect("run powershell");
    assert_eq!(
        status.code(),
        Some(2),
        "a console standard input must exit 2 at once (99 means it waited)"
    );
}

#[cfg(windows)]
fn powershell_quote(value: &Path) -> String {
    format!("'{}'", value.to_string_lossy().replace('\'', "''"))
}
