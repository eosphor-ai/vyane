#![allow(clippy::unwrap_used)]
//! `vyane collaborate`: dry-run previews, closed-input rejection, and bounded
//! review, consensus, and debate runs against a local HTTP fixture.

use crate::common;
use common::CommandEnvExt as _;

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CONFIG: &str = "config.toml";
const DATA_DIR: &str = "vyane-data";
const TASK: &str = "assess the rollout plan task-body-marker-c41a";
const SECRET: &str = "sk-collab-cli-secret-sentinel-93d1";
const ALPHA: &str = "fixture/alpha";
const BETA: &str = "fixture/beta";
const ALPHA_R1: &str = "alpha-round-one-reply-6b20";
const BETA_R1: &str = "beta-round-one-reply-0e7c";

struct Stub {
    server: MockServer,
    root: TempDir,
}

fn reply(content: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "model": "fixture",
        "choices": [{
            "message": {"role": "assistant", "content": content},
            "finish_reason": "stop"
        }]
    }))
}

impl Stub {
    /// One loopback provider. Nothing answers until a test mounts replies.
    async fn new() -> Self {
        let server = MockServer::start().await;
        let root = common::private_tempdir();
        fs::write(
            root.path().join(CONFIG),
            format!(
                r#"
                [providers.fixture]
                base_url = "{}"
                api_key_env = "VYANE_CLI_TEST_KEY"
                auth_style = "bearer"
                protocol = "openai_chat"
                default_model = "unused"
                "#,
                server.uri()
            ),
        )
        .unwrap();
        Self { server, root }
    }

    /// Answer `model` with `first` once, then with `later` for every call after.
    async fn script(&self, model: &str, first: &str, later: &str) {
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(body_partial_json(json!({"model": model})))
            .respond_with(reply(first))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&self.server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(body_partial_json(json!({"model": model})))
            .respond_with(reply(later))
            .with_priority(2)
            .mount(&self.server)
            .await;
    }

    fn command(&self) -> Command {
        let root = self.root.path();
        let mut command = Command::cargo_bin("vyane").unwrap();
        command
            .env_clear()
            .preserve_llvm_profile_file()
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("XDG_CONFIG_HOME", root.join("xdg-config"))
            .env("XDG_DATA_HOME", root.join("xdg-data"))
            .env("VYANE_DATA_DIR", root.join(DATA_DIR))
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("COLUMNS", "80")
            .env("LC_ALL", "C")
            .env("VYANE_CLI_TEST_KEY", SECRET)
            .current_dir(root)
            .timeout(Duration::from_secs(60));
        for key in ["SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command.arg("--config").arg(root.join(CONFIG));
        command
    }

    /// Request bodies in arrival order.
    async fn bodies(&self) -> Vec<String> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| String::from_utf8_lossy(&request.body).into_owned())
            .collect()
    }

    /// Only the config file exists: no runtime storage was opened.
    fn assert_no_storage(&self) {
        let mut names: Vec<OsString> = fs::read_dir(self.root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, vec![OsString::from(CONFIG)]);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf-8 output")
}

fn model_of(body: &str) -> String {
    let value: Value = serde_json::from_str(body).unwrap();
    value["model"].as_str().unwrap().to_owned()
}

fn assert_hidden(stdout: &str, stderr: &str, root: &Path, uri: &str) {
    let root = root.to_string_lossy();
    for hidden in [
        TASK,
        "task-body-marker-c41a",
        SECRET,
        uri,
        root.as_ref(),
        "End with one final line",
    ] {
        assert!(
            !stdout.contains(hidden) && !stderr.contains(hidden),
            "leaked {hidden}: stdout={stdout} stderr={stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn help_lists_every_option_without_storage() {
    let stub = Stub::new().await;
    let help = stub
        .command()
        .args(["collaborate", "--help"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    let stdout = text(&help.stdout);
    for needle in [
        "Usage: vyane collaborate",
        "<TASK>",
        "--pattern",
        "review",
        "consensus",
        "debate",
        "--participant",
        "--max-rounds",
        "--no-round-context",
        "--dry-run",
        "--json",
        "vyane-collaborate.v1",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in {stdout}");
    }
    assert!(help.stderr.is_empty());
    stub.assert_no_storage();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_json_validates_every_pattern_without_calls_or_storage() {
    let stub = Stub::new().await;
    for (pattern, participants) in [
        ("review", vec![ALPHA]),
        ("consensus", vec![ALPHA, BETA]),
        ("debate", vec![BETA, ALPHA]),
    ] {
        let mut command = stub.command();
        command.args([
            "collaborate",
            TASK,
            "--dry-run",
            "--json",
            "--pattern",
            pattern,
        ]);
        for participant in &participants {
            command.args(["--participant", participant]);
        }
        let output = command.output().unwrap();
        let stdout = text(&output.stdout);
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{pattern}: {stderr}");
        assert!(stderr.is_empty(), "{pattern}: {stderr}");
        let document: Value = serde_json::from_str(&stdout).unwrap();
        let expected_participants: Vec<Value> = participants
            .iter()
            .map(|participant| {
                let (provider, model) = participant.split_once('/').unwrap();
                json!({"provider": provider, "model": model, "protocol": "openai_chat"})
            })
            .collect();
        assert_eq!(
            document,
            json!({
                "schema": "vyane-collaborate.v1",
                "mode": "dry_run",
                "status": "valid",
                "pattern": pattern,
                "max_rounds": 4,
                "round_context": true,
                "sandbox": "read_only",
                "participants": expected_participants,
            })
        );
        assert_hidden(&stdout, &stderr, stub.root.path(), &stub.server.uri());
    }
    assert!(stub.bodies().await.is_empty(), "dry run called a model");
    stub.assert_no_storage();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_human_preview_reflects_flags() {
    let stub = Stub::new().await;
    let output = stub
        .command()
        .args(["collaborate", TASK, "--dry-run", "--pattern", "debate"])
        .args([
            "--participant",
            ALPHA,
            "--participant",
            "target:fixture/beta",
        ])
        .args(["--max-rounds", "16", "--no-round-context"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(output.stderr.is_empty());
    assert_eq!(
        text(&output.stdout),
        "\
collaboration: valid
pattern: debate
max rounds: 16
round context: off
sandbox: read-only
participant: fixture/alpha
participant: fixture/beta
"
    );
    assert!(stub.bodies().await.is_empty());
    stub.assert_no_storage();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_input_exits_2_without_calls_or_storage() {
    let stub = Stub::new().await;
    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        (
            "empty task",
            vec!["   ", "--participant", ALPHA],
            "collaboration task is empty",
        ),
        (
            "one consensus participant",
            vec![TASK, "--pattern", "consensus", "--participant", ALPHA],
            "too_few_participants",
        ),
        (
            "one debate participant",
            vec![TASK, "--pattern", "debate", "--participant", ALPHA],
            "too_few_participants",
        ),
        (
            "duplicate participant",
            vec![
                TASK,
                "--pattern",
                "consensus",
                "--participant",
                ALPHA,
                "--participant",
                "target:fixture/alpha",
            ],
            "duplicate_participant",
        ),
        (
            "zero rounds",
            vec![TASK, "--participant", ALPHA, "--max-rounds", "0"],
            "invalid_max_rounds",
        ),
        (
            "seventeen rounds",
            vec![TASK, "--participant", ALPHA, "--max-rounds", "17"],
            "invalid_max_rounds",
        ),
        (
            "too many participants",
            vec![
                TASK,
                "--participant",
                "fixture/a",
                "--participant",
                "fixture/b",
                "--participant",
                "fixture/c",
                "--participant",
                "fixture/d",
                "--participant",
                "fixture/e",
            ],
            "too_many_participants",
        ),
        (
            "profile name",
            vec![TASK, "--participant", "auto"],
            "must be provider/model",
        ),
        (
            "unknown provider",
            vec![TASK, "--participant", "missing-provider-5f1d/alpha"],
            "participant is not configured",
        ),
        ("no participant", vec![TASK], "--participant <TARGET>"),
        (
            "unknown pattern",
            vec![TASK, "--pattern", "vote", "--participant", ALPHA],
            "invalid value",
        ),
    ];
    for (name, args, expected) in cases {
        for dry_run in [false, true] {
            let mut command = stub.command();
            command.arg("collaborate").args(&args).arg("--json");
            if dry_run {
                command.arg("--dry-run");
            }
            let output = command.output().unwrap();
            let stdout = text(&output.stdout);
            let stderr = text(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{name}: {stderr}");
            assert!(stdout.is_empty(), "{name}: {stdout}");
            assert!(stderr.contains(expected), "{name}: {stderr}");
            assert!(
                !stderr.contains("missing-provider-5f1d"),
                "{name}: {stderr}"
            );
            assert_hidden(&stdout, &stderr, stub.root.path(), &stub.server.uri());
        }
    }
    assert!(
        stub.bodies().await.is_empty(),
        "invalid input called a model"
    );
    stub.assert_no_storage();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consensus_converges_in_round_two_with_round_context() {
    let stub = Stub::new().await;
    stub.script(
        "alpha",
        &format!("{ALPHA_R1}\nVERDICT: continue"),
        "alpha agrees now\nVERDICT: consensus",
    )
    .await;
    stub.script(
        "beta",
        &format!("{BETA_R1}\nVERDICT: consensus"),
        "beta still agrees\nVERDICT: consensus",
    )
    .await;
    let task = format!("{TASK} {SECRET}");
    let output = stub
        .command()
        .args(["collaborate", &task, "--pattern", "consensus", "--json"])
        .args(["--participant", ALPHA, "--participant", BETA])
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_hidden(&stdout, &stderr, stub.root.path(), &stub.server.uri());

    let document: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["schema"], "vyane-collaborate.v1");
    assert_eq!(document["mode"], "run");
    assert_eq!(document["status"], "converged");
    assert_eq!(document["pattern"], "consensus");
    assert_eq!(document["round_context"], true);
    assert_eq!(document["sandbox"], "read_only");
    assert_eq!(document["rounds_completed"], 2);
    let turns: Vec<(u64, String, String)> = document["turns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|turn| {
            (
                turn["round"].as_u64().unwrap(),
                turn["participant"].as_str().unwrap().to_owned(),
                turn["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        turns,
        vec![
            (1, ALPHA.to_owned(), "continue".to_owned()),
            (1, BETA.to_owned(), "consensus".to_owned()),
            (2, ALPHA.to_owned(), "consensus".to_owned()),
            (2, BETA.to_owned(), "consensus".to_owned()),
        ]
    );

    let bodies = stub.bodies().await;
    let models: Vec<String> = bodies.iter().map(|body| model_of(body)).collect();
    assert_eq!(models, ["alpha", "beta", "alpha", "beta"]);
    for body in &bodies {
        assert!(
            body.contains("task-body-marker-c41a"),
            "task missing: {body}"
        );
    }
    for body in &bodies[..2] {
        assert!(!body.contains("Earlier rounds"), "round one: {body}");
    }
    for body in &bodies[2..] {
        assert!(body.contains("Earlier rounds"), "round two: {body}");
        assert!(body.contains(ALPHA_R1), "round two misses alpha: {body}");
        assert!(body.contains(BETA_R1), "round two misses beta: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_round_context_keeps_round_two_prompt_to_the_task() {
    let stub = Stub::new().await;
    stub.script(
        "alpha",
        &format!("{ALPHA_R1}\nVERDICT: continue"),
        "alpha agrees now\nVERDICT: consensus",
    )
    .await;
    stub.script(
        "beta",
        &format!("{BETA_R1}\nVERDICT: continue"),
        "beta agrees now\nVERDICT: consensus",
    )
    .await;
    let output = stub
        .command()
        .args([
            "collaborate",
            TASK,
            "--pattern",
            "debate",
            "--no-round-context",
        ])
        .args(["--participant", ALPHA, "--participant", BETA])
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stdout.starts_with("status: converged\npattern: debate\nrounds: 2\n"));
    assert!(!stdout.contains("task-body-marker-c41a"));

    let bodies = stub.bodies().await;
    assert_eq!(bodies.len(), 4);
    for body in &bodies {
        assert!(body.contains("task-body-marker-c41a"));
        assert!(!body.contains("Earlier rounds"), "context leaked: {body}");
        assert!(!body.contains(ALPHA_R1), "alpha reply leaked: {body}");
        assert!(!body.contains(BETA_R1), "beta reply leaked: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_verdict_halts_before_remaining_participants() {
    let stub = Stub::new().await;
    stub.script(
        "alpha",
        "alpha objects\nVERDICT: stopped",
        "unused\nVERDICT: consensus",
    )
    .await;
    stub.script(
        "beta",
        "unused\nVERDICT: consensus",
        "unused\nVERDICT: consensus",
    )
    .await;
    let output = stub
        .command()
        .args(["collaborate", TASK, "--pattern", "consensus", "--json"])
        .args(["--participant", ALPHA, "--participant", BETA])
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    let document: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(document["status"], "stopped");
    assert_eq!(document["rounds_completed"], 1);
    assert_eq!(document["turns"].as_array().unwrap().len(), 1);
    assert_eq!(document["turns"][0]["participant"], ALPHA);
    assert_eq!(document["turns"][0]["outcome"], "stopped");

    let models: Vec<String> = stub.bodies().await.iter().map(|b| model_of(b)).collect();
    assert_eq!(models, ["alpha"], "beta must not be called");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_reaching_the_round_limit_exits_1() {
    let stub = Stub::new().await;
    stub.script(
        "alpha",
        "needs work\nVERDICT: continue",
        "still needs work\nVERDICT: continue",
    )
    .await;
    let output = stub
        .command()
        .args([
            "collaborate",
            TASK,
            "--participant",
            ALPHA,
            "--max-rounds",
            "2",
        ])
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let document: Value = serde_json::from_str(&text(&output.stdout)).unwrap();
    assert_eq!(document["status"], "max_rounds_reached");
    assert_eq!(document["pattern"], "review");
    assert_eq!(document["rounds_completed"], 2);
    assert_eq!(stub.bodies().await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reply_without_a_verdict_fails_closed_without_leaking() {
    let stub = Stub::new().await;
    stub.script("alpha", "no verdict here", "no verdict here")
        .await;
    stub.script(
        "beta",
        "unused\nVERDICT: consensus",
        "unused\nVERDICT: consensus",
    )
    .await;
    let task = format!("{TASK} {SECRET}");
    let output = stub
        .command()
        .args(["collaborate", &task, "--pattern", "consensus", "--json"])
        .args(["--participant", ALPHA, "--participant", BETA])
        .output()
        .unwrap();
    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(stderr.contains("unusable output"), "{stderr}");
    assert_hidden(&stdout, &stderr, stub.root.path(), &stub.server.uri());
    let models: Vec<String> = stub.bodies().await.iter().map(|b| model_of(b)).collect();
    assert_eq!(models, ["alpha"]);
}
