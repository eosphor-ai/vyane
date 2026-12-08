#![allow(clippy::unwrap_used)]
//! `vyane decompose`: offline dry-run previews, closed-input rejection, and
//! layered runs against a local HTTP fixture.

use crate::common;
use common::CommandEnvExt as _;

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{body_partial_json, body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SENTINEL: &str = "invalid-config.toml";
const SENTINEL_BODY: &str = "this is not valid TOML\n";
const TASK: &str = "assemble the quarterly report task-body-marker-7f3e";

/// `root -> left, right -> merge`, listed out of order on purpose.
const DIAMOND: &str = r#"{
  "should_decompose": true,
  "subtasks": [
    {"name": "merge", "task": "STEP-MERGE combine both halves", "depends_on": ["right", "left"]},
    {"name": "right", "task": "STEP-RIGHT write the second half", "depends_on": ["root"]},
    {"name": "left", "task": "STEP-LEFT write the first half", "depends_on": ["root"]},
    {"name": "root", "task": "STEP-ROOT gather the facts"}
  ]
}"#;

fn fixture() -> TempDir {
    let root = common::private_tempdir();
    fs::write(root.path().join(SENTINEL), SENTINEL_BODY).expect("write sentinel config");
    root
}

/// Clear inherited config and point every home and data root at `root`.
fn offline(root: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_clear()
        .preserve_llvm_profile_file()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("VYANE_DATA_DIR", root.join("vyane-data"))
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C")
        .current_dir(root)
        .timeout(Duration::from_secs(30))
        .arg("--config")
        .arg(SENTINEL);
    command
}

fn assert_untouched(root: &Path) {
    assert_eq!(
        fs::read_to_string(root.join(SENTINEL)).expect("read sentinel"),
        SENTINEL_BODY
    );
    let mut names: Vec<OsString> = fs::read_dir(root)
        .expect("read fixture")
        .map(|entry| entry.expect("fixture entry").file_name())
        .collect();
    names.sort();
    assert_eq!(names, vec![OsString::from(SENTINEL)]);
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("utf-8 output")
}

#[test]
fn decompose_help_lists_every_option_without_storage() {
    let root = fixture();
    let help = offline(root.path())
        .args(["decompose", "--help"])
        .output()
        .expect("decompose help");
    assert_eq!(help.status.code(), Some(0));
    let stdout = text(&help.stdout);
    for needle in [
        "Usage: vyane decompose",
        "[TASK]",
        "--target",
        "--planner",
        "--synthesizer",
        "--plan-json",
        "--plan-file",
        "--dry-run",
        "--no-dependency-context",
        "--max-subtasks",
        "--max-layers",
        "--max-concurrency",
        "--json",
        "vyane-decompose.v1",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in {stdout}");
    }
    assert!(help.stderr.is_empty());
    assert_untouched(root.path());
}

#[test]
fn dry_run_previews_diamond_layers_deterministically_without_storage() {
    let root = fixture();
    let human = offline(root.path())
        .args(["decompose", TASK, "--dry-run", "--plan-json", DIAMOND])
        .output()
        .expect("human dry run");
    assert_eq!(human.status.code(), Some(0), "{}", text(&human.stderr));
    assert!(human.stderr.is_empty());
    let stdout = text(&human.stdout);
    assert_eq!(
        stdout,
        "\
plan: valid
subtasks: 4
layers: 3
layer 0: root
layer 1: left, right
layer 2: merge
"
    );
    assert_untouched(root.path());

    let run_json = || {
        offline(root.path())
            .args(["decompose", TASK, "--dry-run", "--json"])
            .args(["--plan-json", DIAMOND])
            .args(["--target", "fixture/worker"])
            .output()
            .expect("json dry run")
    };
    let first = run_json();
    let second = run_json();
    assert_eq!(first.status.code(), Some(0), "{}", text(&first.stderr));
    assert!(first.stderr.is_empty());
    assert_eq!(first.stdout, second.stdout, "preview must be deterministic");
    let stdout = text(&first.stdout);
    for hidden in [TASK, "task-body-marker", "STEP-", "gather the facts"] {
        assert!(!stdout.contains(hidden), "echoed {hidden}: {stdout}");
    }
    let document: Value = serde_json::from_str(&stdout).expect("preview json");
    assert_eq!(document["schema"], "vyane-decompose.v1");
    assert_eq!(document["mode"], "dry_run");
    assert_eq!(document["status"], "valid");
    assert_eq!(document["plan_source"], "provided");
    assert_eq!(document["subtask_count"], 4);
    assert_eq!(document["layer_count"], 3);
    assert_eq!(
        document["layers"],
        json!([["root"], ["left", "right"], ["merge"]])
    );
    assert_eq!(document["subtasks"][0]["name"], "root");
    assert_eq!(document["subtasks"][0]["layer"], 0);
    assert_eq!(document["subtasks"][0]["provider"], "auto");
    assert_eq!(document["subtasks"][0]["depends_on"], json!([]));
    assert_eq!(document["subtasks"][3]["name"], "merge");
    assert_eq!(document["subtasks"][3]["layer"], 2);
    assert_eq!(
        document["subtasks"][3]["depends_on"],
        json!(["left", "right"])
    );
    assert!(document["subtasks"][0].get("task").is_none());
    assert_untouched(root.path());
}

#[test]
fn dry_run_reads_a_plan_file() {
    let root = fixture();
    let plans = common::private_tempdir();
    let plan = plans.path().join("plan.json");
    fs::write(&plan, DIAMOND).unwrap();
    let output = offline(root.path())
        .args(["decompose", "--dry-run", "--plan-file"])
        .arg(&plan)
        .output()
        .expect("plan file dry run");
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("layer 1: left, right\n"));
    assert_untouched(root.path());
}

fn plan(subtasks: &Value) -> String {
    json!({"should_decompose": true, "subtasks": subtasks}).to_string()
}

#[test]
fn invalid_input_exits_2_before_config_or_storage() {
    let root = fixture();
    let secret = "sk-live-4f9a8b7c6d5e4f3a2b1c";
    let cyclic = plan(&json!([
        {"name": "a", "task": "x", "depends_on": ["b"]},
        {"name": "b", "task": "y", "depends_on": ["a"]}
    ]));
    let unknown = plan(&json!([
        {"name": "a", "task": "x", "depends_on": ["ghost"]}
    ]));
    let duplicate = plan(&json!([
        {"name": "a", "task": "x"},
        {"name": "a", "task": "y"}
    ]));
    let empty_name = plan(&json!([{"name": "", "task": "x"}]));
    let control_name = plan(&json!([{"name": "a\u{7}b", "task": "x"}]));
    let empty_plan = plan(&json!([]));
    let secret_body = plan(&json!([
        {"name": "a", "task": secret, "depends_on": ["a"]}
    ]));
    let missing_file = root.path().join("missing-plan.json");

    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec!["--dry-run".into()],
            "--dry-run requires --plan-json or --plan-file",
        ),
        (
            vec!["--dry-run".into(), TASK.into()],
            "--dry-run requires --plan-json or --plan-file",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), "{not json".into()],
            "decomposition plan JSON is not valid",
        ),
        (
            vec![
                "--dry-run".into(),
                "--plan-json".into(),
                format!("{{\"subtasks\": [], \"extra\": \"{secret}\"}}"),
            ],
            "decomposition plan JSON is not valid",
        ),
        (
            vec![
                "--dry-run".into(),
                "--plan-file".into(),
                missing_file.to_string_lossy().into_owned(),
            ],
            "decomposition plan file could not be read",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), cyclic.clone()],
            "decomposition plan is invalid (cyclic_dependency)",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--plan-json".into(),
                cyclic,
            ],
            "decomposition plan is invalid (cyclic_dependency)",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--plan-json".into(),
                unknown,
            ],
            "decomposition plan is invalid (unknown_dependency)",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), duplicate],
            "decomposition plan is invalid (duplicate_subtask_name)",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), empty_name],
            "decomposition plan is invalid (empty_subtask_name)",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), control_name],
            "decomposition plan is invalid (subtask_name_control_char)",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), empty_plan],
            "decomposition plan is invalid (empty_plan)",
        ),
        (
            vec!["--dry-run".into(), "--plan-json".into(), secret_body],
            "decomposition plan is invalid (self_dependency)",
        ),
        (
            vec![
                "--dry-run".into(),
                "--plan-json".into(),
                DIAMOND.into(),
                "--max-subtasks".into(),
                "3".into(),
            ],
            "decomposition plan is invalid (too_many_subtasks)",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--plan-json".into(),
                DIAMOND.into(),
                "--max-layers".into(),
                "2".into(),
            ],
            "decomposition plan is invalid (too_many_layers)",
        ),
        (
            vec![
                "--dry-run".into(),
                "--plan-json".into(),
                DIAMOND.into(),
                "--max-subtasks".into(),
                "0".into(),
            ],
            "max subtasks must be from 1 through 16",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--max-subtasks".into(),
                "17".into(),
            ],
            "max subtasks must be from 1 through 16",
        ),
        (
            vec![
                "--dry-run".into(),
                "--plan-json".into(),
                DIAMOND.into(),
                "--max-layers".into(),
                "0".into(),
            ],
            "max layers must be from 1 through 8",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--max-layers".into(),
                "9".into(),
            ],
            "max layers must be from 1 through 8",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--max-concurrency".into(),
                "0".into(),
            ],
            "max concurrency must be from 1 through 8",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--max-concurrency".into(),
                "9".into(),
            ],
            "max concurrency must be from 1 through 8",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                format!("fixture/{secret} x"),
            ],
            "decomposition target is empty or not allowed",
        ),
        (
            vec![
                TASK.into(),
                "--target".into(),
                "fixture/worker".into(),
                "--synthesizer".into(),
                String::new(),
            ],
            "decomposition target is empty or not allowed",
        ),
        (
            vec!["   ".into(), "--target".into(), "fixture/worker".into()],
            "decomposition task is empty",
        ),
        (
            vec!["--target".into(), "fixture/worker".into()],
            "decompose requires a task unless a plan is supplied",
        ),
        (vec![TASK.into()], "--target <TARGET>"),
    ];

    for (args, message) in cases {
        let output = offline(root.path())
            .arg("decompose")
            .args(&args)
            .output()
            .expect("run invalid decompose");
        let stdout = text(&output.stdout);
        let stderr = text(&output.stderr);
        let shown: Vec<String> = args
            .iter()
            .map(|arg| arg.chars().take(80).collect())
            .collect();
        assert_eq!(
            output.status.code(),
            Some(2),
            "args={shown:?} stdout={stdout} stderr={stderr}"
        );
        assert!(
            stderr.contains(message),
            "args={shown:?} expected {message}; stderr={stderr}"
        );
        assert!(
            !stderr.contains("config error"),
            "config was read: {stderr}"
        );
        assert!(stdout.is_empty(), "{stdout}");
        for hidden in [secret, "sk-", "task-body-marker"] {
            assert!(
                !stdout.contains(hidden) && !stderr.contains(hidden),
                "echoed closed input: {stderr}"
            );
        }
        assert_untouched(root.path());
    }
}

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

fn failure() -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({"error": {"message": "fixture failure"}}))
}

impl Stub {
    /// Planner, worker, and synthesizer models on one loopback provider.
    /// Worker replies are chosen by the step marker in the subtask prompt.
    async fn new(failing_step: Option<&str>) -> Self {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(body_partial_json(json!({"model": "planner"})))
            .respond_with(reply(DIAMOND))
            .mount(&server)
            .await;
        for (marker, answer) in [
            ("STEP-ROOT", "root-facts"),
            ("STEP-LEFT", "left-half"),
            ("STEP-RIGHT", "right-half"),
            ("STEP-MERGE", "merge-draft"),
        ] {
            let template = if failing_step == Some(marker) {
                failure()
            } else {
                reply(answer)
            };
            Mock::given(method("POST"))
                .and(path("/v1/chat/completions"))
                .and(body_partial_json(json!({"model": "worker"})))
                .and(body_string_contains(marker))
                .respond_with(template)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(body_partial_json(json!({"model": "synth"})))
            .respond_with(reply("merged-answer"))
            .mount(&server)
            .await;

        let root = common::private_tempdir();
        fs::write(
            root.path().join("config.toml"),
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

    fn command(&self) -> Command {
        let root = self.root.path();
        let mut command = Command::cargo_bin("vyane").unwrap();
        command
            .env_clear()
            .preserve_llvm_profile_file()
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("VYANE_DATA_DIR", root)
            .env("NO_COLOR", "1")
            .env("VYANE_CLI_TEST_KEY", "sk-test")
            .current_dir(root)
            .timeout(Duration::from_secs(60));
        for key in ["SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command.arg("--config").arg(root.join("config.toml"));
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
}

fn position(bodies: &[String], needle: &str) -> usize {
    bodies
        .iter()
        .position(|body| body.contains(needle))
        .unwrap_or_else(|| panic!("no request carried {needle}"))
}

fn count(bodies: &[String], needle: &str) -> usize {
    bodies.iter().filter(|body| body.contains(needle)).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planner_layers_and_synthesizer_run_end_to_end() {
    let stub = Stub::new(None).await;
    let output = stub
        .command()
        .args(["decompose", TASK, "--json"])
        .args(["--planner", "fixture/planner"])
        .args(["--target", "fixture/worker"])
        .args(["--synthesizer", "fixture/synth"])
        .args(["--max-concurrency", "2"])
        .output()
        .expect("decompose run");
    let stdout = text(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={stdout} stderr={}",
        text(&output.stderr)
    );
    assert!(!stdout.contains(TASK) && !stdout.contains("task-body-marker"));
    assert!(!stdout.contains("STEP-"), "subtask instructions leaked");

    let document: Value = serde_json::from_str(&stdout).expect("run json");
    assert_eq!(document["schema"], "vyane-decompose.v1");
    assert_eq!(document["mode"], "run");
    assert_eq!(document["status"], "completed");
    assert_eq!(document["plan_source"], "planner");
    assert_eq!(document["layer_count"], 3);
    assert_eq!(document["completed_layers"], 3);
    assert_eq!(
        document["layers"],
        json!([["root"], ["left", "right"], ["merge"]])
    );
    let names: Vec<&str> = document["subtasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|outcome| outcome["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["root", "left", "right", "merge"]);
    assert_eq!(document["subtasks"][0]["status"]["state"], "succeeded");
    assert_eq!(document["subtasks"][0]["target"], "fixture/worker");
    assert_eq!(document["subtasks"][0]["output"], "root-facts");
    assert_eq!(document["subtasks"][3]["output"], "merge-draft");
    assert_eq!(document["merged_output"], "merged-answer");
    assert!(document.get("synthesis_fault").is_none());

    let bodies = stub.bodies().await;
    assert_eq!(bodies.len(), 6, "planner + four subtasks + merge");
    let planner = position(&bodies, "\"planner\"");
    let root = position(&bodies, "STEP-ROOT");
    let left = position(&bodies, "STEP-LEFT");
    let right = position(&bodies, "STEP-RIGHT");
    let merge = position(&bodies, "STEP-MERGE");
    let synth = position(&bodies, "\"synth\"");
    assert_eq!(planner, 0);
    assert!(root < left && root < right, "layer 0 runs first");
    assert!(left < merge && right < merge, "layer 2 waits for layer 1");
    assert_eq!(synth, 5, "merge step runs last");
    assert!(bodies[planner].contains("task-body-marker"));
    assert!(
        bodies[left].contains("root-facts"),
        "dependency output forwarded"
    );
    assert!(bodies[merge].contains("left-half") && bodies[merge].contains("right-half"));
    assert!(bodies[synth].contains("merge-draft"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supplied_plan_skips_the_planner_and_prints_a_human_report() {
    let stub = Stub::new(None).await;
    let output = stub
        .command()
        .args(["decompose", "--plan-json", DIAMOND])
        .args(["--target", "fixture/worker"])
        .output()
        .expect("supplied plan run");
    let stdout = text(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        stdout,
        "\
status: completed
plan: provided
layers: 3 completed of 3
layer 0 root succeeded on fixture/worker
layer 1 left succeeded on fixture/worker
layer 1 right succeeded on fixture/worker
layer 2 merge succeeded on fixture/worker

## root
root-facts

## left
left-half

## right
right-half

## merge
merge-draft
"
    );
    let bodies = stub.bodies().await;
    assert_eq!(bodies.len(), 4);
    assert_eq!(count(&bodies, "\"planner\""), 0);
    assert_eq!(count(&bodies, "\"synth\""), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_layer_blocks_later_layers_and_the_merge() {
    let stub = Stub::new(Some("STEP-LEFT")).await;
    let output = stub
        .command()
        .args(["decompose", TASK, "--json"])
        .args(["--planner", "fixture/planner"])
        .args(["--target", "fixture/worker"])
        .args(["--synthesizer", "fixture/synth"])
        .output()
        .expect("failing run");
    let stdout = text(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={stdout} stderr={}",
        text(&output.stderr)
    );
    assert!(!stdout.contains("task-body-marker"));
    let document: Value = serde_json::from_str(&stdout).expect("failure json");
    assert_eq!(document["status"], "subtask_failed");
    assert_eq!(document["completed_layers"], 1);
    assert_eq!(document["subtasks"][0]["status"]["state"], "succeeded");
    assert_eq!(document["subtasks"][1]["name"], "left");
    assert_eq!(document["subtasks"][1]["status"]["state"], "failed");
    assert_eq!(document["subtasks"][1]["status"]["fault"], "unavailable");
    assert!(document["subtasks"][1].get("output").is_none());
    assert_eq!(document["subtasks"][2]["name"], "right");
    assert_eq!(document["subtasks"][2]["status"]["state"], "succeeded");
    assert_eq!(document["subtasks"][3]["name"], "merge");
    assert_eq!(document["subtasks"][3]["status"]["state"], "skipped");
    assert!(document.get("merged_output").is_none());

    let bodies = stub.bodies().await;
    assert_eq!(count(&bodies, "STEP-MERGE"), 0, "layer 2 must not start");
    assert_eq!(count(&bodies, "\"synth\""), 0, "merge step must not run");
    assert_eq!(bodies.len(), 4, "planner + root + left + right");
}

const STEP_A_TASK: &str = "STEP-A collect the source notes";
const STEP_B_TASK: &str = "STEP-B write the summary";
const STEP_A_OUTPUT: &str = "upstream-alpha-9c2e";
const STEP_B_OUTPUT: &str = "summary-beta-4d1a";
/// Header the runner appends when dependency context is on.
const DEPENDENCY_SECTION: &str = "Results from earlier subtasks";

fn two_layer_plan() -> String {
    plan(&json!([
        {"name": "step-a", "task": STEP_A_TASK},
        {"name": "step-b", "task": STEP_B_TASK, "depends_on": ["step-a"]}
    ]))
}

/// One worker model. Replies are chosen by the subtask instruction in the prompt.
async fn worker_stub() -> Stub {
    let server = MockServer::start().await;
    for (marker, answer) in [(STEP_A_TASK, STEP_A_OUTPUT), (STEP_B_TASK, STEP_B_OUTPUT)] {
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(body_partial_json(json!({"model": "worker"})))
            .and(body_string_contains(marker))
            .respond_with(reply(answer))
            .mount(&server)
            .await;
    }
    let root = common::private_tempdir();
    fs::write(
        root.path().join("config.toml"),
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
    Stub { server, root }
}

fn body_with(bodies: &[String], needle: &str) -> String {
    bodies
        .iter()
        .find(|body| body.contains(needle))
        .unwrap_or_else(|| panic!("no request carried {needle}"))
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_dependency_context_omits_upstream_output_from_the_next_prompt() {
    let plan_json = two_layer_plan();

    let default_stub = worker_stub().await;
    let default_run = default_stub
        .command()
        .args(["decompose", "--json", "--plan-json", &plan_json])
        .args(["--target", "fixture/worker"])
        .output()
        .expect("default decompose");
    let default_stdout = text(&default_run.stdout);
    assert_eq!(
        default_run.status.code(),
        Some(0),
        "stdout={default_stdout} stderr={}",
        text(&default_run.stderr)
    );
    assert_report_hides_instructions(&default_stdout);

    let default_bodies = default_stub.bodies().await;
    assert_eq!(default_bodies.len(), 2, "step-a and step-b only");
    let default_step_b = body_with(&default_bodies, STEP_B_TASK);
    assert!(
        default_step_b.contains(STEP_A_OUTPUT),
        "default prompt must include the step-a output"
    );
    assert!(
        default_step_b.contains(DEPENDENCY_SECTION),
        "default prompt must include the dependency section"
    );
    assert!(
        default_step_b.contains("### step-a"),
        "default prompt must name step-a"
    );
    let default_step_a = body_with(&default_bodies, STEP_A_TASK);
    assert!(!default_step_a.contains(STEP_A_OUTPUT));
    assert!(!default_step_a.contains(DEPENDENCY_SECTION));

    let opted_stub = worker_stub().await;
    let opted_run = opted_stub
        .command()
        .args(["decompose", "--json", "--no-dependency-context"])
        .args(["--plan-json", &plan_json, "--target", "fixture/worker"])
        .output()
        .expect("opt-out decompose");
    let opted_stdout = text(&opted_run.stdout);
    assert_eq!(
        opted_run.status.code(),
        Some(0),
        "stdout={opted_stdout} stderr={}",
        text(&opted_run.stderr)
    );
    assert_report_hides_instructions(&opted_stdout);
    let default_document: Value = serde_json::from_str(&default_stdout).expect("default json");
    let opted_document: Value = serde_json::from_str(&opted_stdout).expect("opt-out json");
    assert_eq!(
        opted_document, default_document,
        "the flag must not change the report document"
    );

    let opted_bodies = opted_stub.bodies().await;
    assert_eq!(opted_bodies.len(), 2, "step-a and step-b only");
    let opted_step_b = body_with(&opted_bodies, STEP_B_TASK);
    assert!(
        !opted_step_b.contains(STEP_A_OUTPUT),
        "opt-out prompt leaked the step-a output: {opted_step_b}"
    );
    assert!(
        !opted_step_b.contains(DEPENDENCY_SECTION),
        "opt-out prompt kept the dependency section: {opted_step_b}"
    );
    assert!(
        !opted_step_b.contains("Dependency results:"),
        "opt-out prompt kept a dependency-results section: {opted_step_b}"
    );
    assert!(opted_step_b.contains(STEP_B_TASK));
    let opted_step_a = body_with(&opted_bodies, STEP_A_TASK);
    assert!(
        !opted_step_a.contains(DEPENDENCY_SECTION),
        "step-a has no dependency"
    );
    assert!(!opted_step_a.contains("Dependency results:"));
    assert!(!opted_step_a.contains(STEP_A_OUTPUT));
}

fn assert_report_hides_instructions(stdout: &str) {
    let document: Value = serde_json::from_str(stdout).expect("run json");
    assert_eq!(document["schema"], "vyane-decompose.v1");
    assert_eq!(document["mode"], "run");
    assert_eq!(document["status"], "completed");
    assert_eq!(document["plan_source"], "provided");
    assert_eq!(document["layer_count"], 2);
    assert_eq!(document["completed_layers"], 2);
    assert_eq!(document["layers"], json!([["step-a"], ["step-b"]]));
    assert_eq!(document["subtasks"][0]["name"], "step-a");
    assert_eq!(document["subtasks"][0]["output"], STEP_A_OUTPUT);
    assert_eq!(document["subtasks"][0]["status"]["state"], "succeeded");
    assert_eq!(document["subtasks"][1]["name"], "step-b");
    assert_eq!(document["subtasks"][1]["output"], STEP_B_OUTPUT);
    assert!(document["subtasks"][0].get("task").is_none());
    assert!(document["subtasks"][1].get("task").is_none());
    for hidden in [STEP_A_TASK, STEP_B_TASK, "collect the source notes"] {
        assert!(!stdout.contains(hidden), "echoed {hidden}: {stdout}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_dependency_context_dry_run_makes_no_model_calls() {
    let stub = worker_stub().await;
    let plan_json = two_layer_plan();
    let run = |extra: &[&str]| {
        let mut command = stub.command();
        command
            .args([
                "decompose",
                "--dry-run",
                "--json",
                "--plan-json",
                &plan_json,
            ])
            .args(["--target", "fixture/worker"])
            .args(extra);
        command.output().expect("dry run")
    };

    let opted = run(&["--no-dependency-context"]);
    let default = run(&[]);
    let stdout = text(&opted.stdout);
    assert_eq!(
        opted.status.code(),
        Some(0),
        "stdout={stdout} stderr={}",
        text(&opted.stderr)
    );
    assert!(opted.stderr.is_empty(), "{}", text(&opted.stderr));
    assert_eq!(
        opted.stdout, default.stdout,
        "dry-run output must stay the same when the flag is set"
    );
    for hidden in [
        STEP_A_TASK,
        STEP_B_TASK,
        STEP_A_OUTPUT,
        "collect the source notes",
        "Dependency results:",
        DEPENDENCY_SECTION,
    ] {
        assert!(!stdout.contains(hidden), "echoed {hidden}: {stdout}");
    }
    let document: Value = serde_json::from_str(&stdout).expect("preview json");
    assert_eq!(document["schema"], "vyane-decompose.v1");
    assert_eq!(document["mode"], "dry_run");
    assert_eq!(document["status"], "valid");
    assert_eq!(document["plan_source"], "provided");
    assert_eq!(document["subtask_count"], 2);
    assert_eq!(document["layer_count"], 2);
    assert_eq!(document["layers"], json!([["step-a"], ["step-b"]]));
    assert_eq!(document["subtasks"][0]["name"], "step-a");
    assert_eq!(document["subtasks"][0]["depends_on"], json!([]));
    assert_eq!(document["subtasks"][1]["name"], "step-b");
    assert_eq!(document["subtasks"][1]["depends_on"], json!(["step-a"]));
    assert!(document["subtasks"][0].get("task").is_none());
    assert!(stub.bodies().await.is_empty(), "dry-run called the model");
}
