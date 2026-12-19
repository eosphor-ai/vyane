//! Engineering callers consume one JSON document, even without --json.
use crate::common::{CommandEnvExt as _, private_tempdir};
use assert_cmd::Command;
use serde_json::{Value, json};
use std::{fs, time::Duration};
use tempfile::TempDir;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

const JOB: &[&str] = &[
    "--role",
    "reviewer",
    "--demo-card",
    "DEMO-17",
    "--round-kind",
    "first",
    "--test-scope",
    "targeted",
    "--test-traffic",
    "none",
    "--model-selected-by",
    "manual",
];

struct Fixture {
    root: TempDir,
    server: MockServer,
}

impl Fixture {
    async fn new(response: ResponseTemplate) -> Self {
        let root = private_tempdir();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(response)
            .mount(&server)
            .await;
        fs::write(
            root.path().join("config.toml"),
            format!(
                r#"
[providers.mock]
base_url = "{}"
protocol = "openai_chat"
auth_style = "bearer"
api_key_env = "MOCK_KEY"
default_model = "fixture"

[profiles.chain]
provider = "mock"
protocol = "openai_chat"
harness = "none"
model = "fixture"
failover = ["backup"]

[profiles.backup]
provider = "mock"
protocol = "openai_chat"
harness = "none"
model = "other"
"#,
                server.uri()
            ),
        )
        .expect("config");
        Self { root, server }
    }

    fn command(&self) -> Command {
        let root = self.root.path();
        let mut command = Command::cargo_bin("vyane").expect("binary");
        command
            .env_clear()
            .preserve_llvm_profile_file()
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("PATH", root)
            .env("VYANE_DATA_DIR", root.join("data"))
            .env("MOCK_KEY", "mock")
            .current_dir(root)
            .timeout(Duration::from_secs(20))
            .args(["--config", "config.toml", "dispatch"]);
        command
    }

    fn dispatch(&self, flags: &[&str], code: i32) -> Value {
        let result = self.command().arg("check").args(flags).assert().code(code);
        serde_json::from_slice(&result.get_output().stdout).expect("one receipt")
    }

    async fn calls(&self) -> usize {
        self.server
            .received_requests()
            .await
            .expect("requests")
            .len()
    }
}

fn answer() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id":"fixture", "model":"fixture",
        "choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":3,"completion_tokens":2}
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projects_native_result_and_records_only_declared_metadata() {
    let f = Fixture::new(answer()).await;
    let target = &["-p", "mock", "-m", "fixture"];
    let v = f.dispatch(&[target.as_slice(), JOB].concat(), 0);
    assert_eq!(v["status"], "success");
    assert_eq!(v["output"], "done");
    assert_eq!(v["provider"], "mock");
    assert_eq!(v["model"], "fixture");
    assert_eq!(v["role"], "reviewer");
    assert_eq!(v["timeout_s"], 3600);
    assert_eq!(v["token_usage"]["input_tokens"], 3);
    assert!(v["session_id"].is_null());
    assert!(!v["run_id"].as_str().expect("run id").is_empty());
    assert_eq!(v["run_id"], v["record"]["run_id"]);
    assert_eq!(v["dispatch_run_id"], v["record"]["run_id"]);
    let ledger = fs::read_to_string(f.root.path().join("data/ledger.jsonl")).expect("ledger");
    let row: Value = serde_json::from_str(&ledger).expect("one terminal record");
    assert_eq!(row["run_id"], v["dispatch_run_id"]);
    for (key, value) in [
        ("card", "DEMO-17"),
        ("role", "reviewer"),
        ("round_kind", "first"),
        ("test_scope_requested", "targeted"),
        ("test_traffic", "none"),
        ("model_selected_by", "manual"),
    ] {
        assert_eq!(row["labels"][format!("engineering.{key}")], value);
    }
    assert!(row["labels"].get("engineering.test_scope_actual").is_none());
    let native = f.dispatch(&["-p", "mock", "--json"], 0);
    assert!(native.get("dispatch_run_id").is_none());
    assert!(native.get("status").is_none());
    assert_eq!(native["record"]["status"], "success");
    f.command()
        .args(["-p", "mock", "--", "--demo-card=DEMO-17"])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("done"));
    assert_eq!(f.calls().await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinguishes_failure_timeout_and_success_without_persistence() {
    for (response, code, status) in [
        (ResponseTemplate::new(400), 1, "error"),
        (answer().set_delay(Duration::from_secs(5)), 1, "timeout"),
        (answer(), 3, "success"),
    ] {
        let f = Fixture::new(response).await;
        if code == 3 {
            fs::create_dir_all(f.root.path().join("data/ledger.jsonl")).expect("break ledger");
        }
        let v = f.dispatch(
            &[JOB, &["-p", "mock", "--timeout-s", "1", "--json"]].concat(),
            code,
        );
        assert_eq!(v["status"], status);
        assert_eq!(v["record"]["status"], status);
        assert_eq!(v["dispatch_run_id"], v["record"]["run_id"]);
        assert_eq!(v["timeout_s"], 1);
        if code == 3 {
            assert_eq!(v["output"], "done");
            assert_eq!(v["persistence"]["ledger"]["state"], "failed");
            assert_eq!(v["code"], "success_unpersisted");
            assert_eq!(v["persistence_complete"], false);
            assert_eq!(v["retryable"], false);
        } else {
            assert!(!v["error"].as_str().expect("error").is_empty());
        }
        assert_eq!(f.calls().await, 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_or_unrepresentable_requests_never_run() {
    let f = Fixture::new(answer()).await;
    // Syntax errors retain clap diagnostics. Check that the unsupported
    // option itself was refused and not an earlier compatibility flag.
    for (flags, rejected) in [
        (&["--owner-user-id", "other"][..], "--owner-user-id"),
        (&["--agent-id", "other"], "--agent-id"),
        (&["--tool-profile", "restricted"], "--tool-profile"),
        (&["--protocol", "other"], "--protocol"),
        (&["--max-retries", "2"], "--max-retries"),
        (&["--failover"], "--failover"),
        (&["--timeout-s", "abc"], "--timeout-s"),
        (&["--timeout-s", "1", "--timeout", "2"], "--timeout"),
        (&["--test-scope-requested", "full"], "--test-scope"),
        (&["--role", "developer"], "--role"),
        (
            &["--origin-namespace", "demo", "--origin-dispatch-id", "job"],
            "--origin-namespace",
        ),
        (&["--unknown-flag"], "--unknown-flag"),
    ] {
        f.command()
            .args(JOB)
            .args(["-p", "mock", "check"])
            .args(flags)
            .assert()
            .code(2)
            .stderr(predicates::str::contains(rejected));
    }
    for flags in [
        &[
            "-p",
            "mock",
            "--role",
            "reviewer",
            "--round-kind",
            "first",
            "--demo-card",
            "OTHER-1",
        ][..],
        &[
            "-p",
            "mock",
            "--origin-namespace",
            "demo",
            "--origin-dispatch-id",
            "job",
        ],
        &[
            "-p",
            "mock",
            "--role",
            "reviewer",
            "--round-kind",
            "rework",
            "--card",
            "DEMO-1",
        ],
    ] {
        f.command().args(flags).arg("check").assert().code(2);
    }
    for extra in [
        &["--fast-mode", "true"][..],
        &["--fast-mode", "false"],
        &["--timeout-s", "0"],
        &["--model", ""],
        &["--model", "auto"],
        &["--sandbox", "full"],
        &["--detach"],
        &["--stream"],
        &["--events", "ndjson"],
        &["--timeout-s", "18446744073709551615"],
        &["--label", "engineering.role=developer"],
        &["--session", "other"],
    ] {
        let v = f.dispatch(&[JOB, &["-p", "mock"], extra].concat(), 2);
        assert_eq!(v["status"], "error", "{extra:?}");
        assert!(v["error"].is_string());
        assert!(v.get("dispatch_run_id").is_none());
    }
    for flags in [
        &[JOB, &["--profile", "chain"]].concat()[..],
        &[JOB, &["-p", "auto"]].concat(),
        &["-p", "mock", "--role", "reviewer", "--card", "DEMO-1"],
    ] {
        assert_eq!(f.dispatch(flags, 2)["status"], "error");
    }
    assert_eq!(f.calls().await, 0);
    assert!(!f.root.path().join("data/ledger.jsonl").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_input_and_unknown_provider_have_no_run_identity() {
    let f = Fixture::new(answer()).await;
    let missing = f
        .command()
        .args(JOB)
        .args(["-p", "mock"])
        .write_stdin("  ")
        .assert()
        .code(1);
    let empty: Value = serde_json::from_slice(&missing.get_output().stdout).expect("one receipt");
    let unknown = f.dispatch(&[JOB, &["-p", "missing"]].concat(), 1);
    for v in [empty, unknown] {
        assert_eq!(v["status"], "error");
        assert!(!v["error"].as_str().expect("message").is_empty());
        assert!(v.get("run_id").is_none());
    }
    assert_eq!(f.calls().await, 0);
}
