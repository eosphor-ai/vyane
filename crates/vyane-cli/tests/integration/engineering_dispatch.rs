//! Engineering callers consume one JSON document, even without --json.
mod harness;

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
        let fixture = Self { root, server };
        fixture.configure(&fixture.server.uri());
        fixture
    }

    fn configure(&self, base_url: &str) {
        fs::write(
            self.root.path().join("config.toml"),
            format!(
                r#"
[providers.mock]
base_url = "{base_url}"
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
"#
            ),
        )
        .expect("config");
    }

    fn extend_config(&self, settings: &str) {
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(self.root.path().join("config.toml"))
            .expect("config")
            .write_all(settings.as_bytes())
            .expect("extend config");
    }

    fn set_protocol(&self, protocol: &str) {
        let path = self.root.path().join("config.toml");
        let config = fs::read_to_string(&path).expect("config");
        fs::write(path, config.replace("openai_chat", protocol)).expect("protocol");
    }

    fn command(&self) -> Command {
        Self::isolated_command(self.root.path())
    }

    fn isolated_command(root: &std::path::Path) -> Command {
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
        // Winsock needs the system directory even for loopback requests.
        #[cfg(windows)]
        command.env(
            "SystemRoot",
            std::env::var_os("SystemRoot").expect("SystemRoot"),
        );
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

// Close *after* receiving the complete POST. Counting accepted connections or
// ledger attempts alone cannot tell us how many copies reached the provider.
async fn disconnect_after_post(f: &Fixture, flags: &[&str]) -> (Value, usize) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    f.configure(&format!(
        "http://{}",
        listener.local_addr().expect("address")
    ));
    let (stop, mut done) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut posts = 0;
        loop {
            let socket = tokio::select! {
                _ = &mut done => return posts,
                next = listener.accept() => next.expect("accept").0,
            };
            let mut request = BufReader::new(socket);
            let mut line = String::new();
            request.read_line(&mut line).await.expect("request line");
            assert!(line.starts_with("POST "));
            let mut len = None;
            loop {
                line.clear();
                assert_ne!(request.read_line(&mut line).await.expect("header"), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((key, value)) = line.split_once(':')
                    && key.eq_ignore_ascii_case("content-length")
                {
                    len = Some(value.trim().parse::<usize>().expect("length"));
                }
            }
            let mut body = vec![0; len.expect("JSON body length")];
            request.read_exact(&mut body).await.expect("full body");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).expect("body")["model"],
                "fixture"
            );
            posts += 1;
            drop(request);
        }
    });
    let receipt = f.dispatch(flags, 1);
    stop.send(()).expect("stop");
    (receipt, server.await.expect("disconnect server"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_post_even_when_delivery_is_uncertain() {
    let mut counts = Vec::new();
    for extra in [&[][..], &["--allow-explicit-harness"]] {
        let flags = [JOB, &["-p", "mock"], extra].concat();
        let unavailable = Fixture::new(ResponseTemplate::new(503)).await;
        let limited = Fixture::new(ResponseTemplate::new(429)).await;
        let redirect =
            Fixture::new(ResponseTemplate::new(307).insert_header("Location", "/unexpected")).await;
        let failed = unavailable.dispatch(&flags, 1);
        let throttled = limited.dispatch(&flags, 1);
        let redirected = redirect.dispatch(&flags, 1);
        let (lost, disconnected) = disconnect_after_post(&limited, &flags).await;
        counts.push([
            unavailable.calls().await,
            limited.calls().await,
            disconnected,
            redirect.calls().await,
        ]);
        for receipt in [failed, throttled, lost, redirected] {
            assert_eq!(receipt["status"], "error");
            assert_eq!(receipt["retryable"], false);
            assert_eq!(receipt["dispatch_run_id"], receipt["record"]["run_id"]);
            assert_eq!(
                receipt["record"]["attempts"]
                    .as_array()
                    .expect("attempts")
                    .len(),
                1
            );
        }
        // An ordinary invocation through either factory retains its retry budget.
        let before = unavailable.calls().await;
        unavailable.dispatch(&[&["--json", "-p", "mock"][..], extra].concat(), 1);
        assert_eq!(unavailable.calls().await - before, 3);
    }
    assert_eq!(
        counts,
        [[1, 1, 1, 1]; 2],
        "make and make_explicit request counts for 503, 429, disconnect, 307"
    );
}

fn answer() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id":"fixture", "model":"fixture",
        "choices":[{"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":3,"completion_tokens":2}
    }))
}

const OVERRIDE: &[&str] = &["--profile", "backup", "-m", "fixture"];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passthrough_cannot_change_effort_stream_or_duplicate_fields() {
    let high = &["--effort", "high"][..];
    let mut unexpected = Vec::new();
    for extra in [&[][..], &["--allow-explicit-harness"]] {
        for (protocol, settings, flags, diagnostic) in [
            (
                "openai_chat",
                "extra.reasoning_effort = 'low'",
                high,
                "reasoning_effort",
            ),
            ("openai_chat", "extra.stream = true", &[][..], "stream"),
            ("openai_chat", "extra.stream = 'false'", high, "stream"),
            (
                "openai_chat",
                "extra.reasoning_effort = 'low'",
                &[],
                "reasoning_effort",
            ),
            (
                "openai_chat",
                "effort = 'high'\nextra.reasoning_effort = 'low'",
                &[],
                "reasoning_effort",
            ),
            ("openai_chat", "extra.messages = []", high, "params.extra"),
            (
                "openai_chat",
                "temperature = 0.2\nextra.temperature = 0.9",
                high,
                "params.extra",
            ),
            (
                "openai_chat",
                "extra.reasoning.effort = 'low'",
                high,
                "params.extra",
            ),
            (
                "openai_responses",
                "extra.reasoning.effort = 'low'",
                high,
                "reasoning",
            ),
            (
                "openai_responses",
                "extra.reasoning.summary = 'auto'",
                high,
                "reasoning",
            ),
            ("openai_responses", "extra.input = []", high, "params.extra"),
            (
                "anthropic_messages",
                "extra.thinking.type = 'disabled'",
                high,
                "params.extra",
            ),
            (
                "gemini",
                "extra.generationConfig.thinkingConfig.thinkingBudget = 1024",
                high,
                "params.extra",
            ),
            ("openai_chat", "", &["--effort", "max"], "max"),
            ("openai_responses", "effort = 'max'", &[], "max"),
        ] {
            let response = if settings == "extra.stream = true" {
                ResponseTemplate::new(200).set_body_raw("data: [DONE]\n\n", "text/event-stream")
            } else {
                answer()
            };
            let f = Fixture::new(response).await;
            f.set_protocol(protocol);
            f.extend_config(&format!("[profiles.backup.params]\n{settings}\n"));
            let output = f
                .command()
                .arg("check")
                .args(JOB)
                .args(OVERRIDE)
                .args(flags)
                .args(extra)
                .output()
                .expect("dispatch");
            let requests = f.server.received_requests().await.expect("requests");
            if !requests.is_empty() {
                for request in requests {
                    let raw = String::from_utf8_lossy(&request.body);
                    unexpected.push(format!(
                        "{extra:?} {protocol} {settings:?} {flags:?}: {raw}"
                    ));
                }
                continue;
            }
            assert_eq!(output.status.code(), Some(2), "{protocol} {settings}");
            let receipt: Value = serde_json::from_slice(&output.stdout).expect("error receipt");
            assert_eq!(receipt["status"], "error");
            assert!(
                receipt["error"]
                    .as_str()
                    .expect("message")
                    .contains(diagnostic),
                "{protocol} {settings} {receipt}"
            );
            assert_eq!(receipt["retryable"], false);
            assert!(receipt.get("run_id").is_none());
            assert!(receipt.get("dispatch_run_id").is_none());
            assert!(!f.root.path().join("data/ledger.jsonl").exists());
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected POSTs:\n{}",
        unexpected.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passthrough_matches_final_effort_on_wire_receipt_and_ledger() {
    for extra in [&[][..], &["--allow-explicit-harness"]] {
        for (protocol, settings, field) in [
            ("openai_chat", "", "reasoning_effort"),
            (
                "openai_chat",
                "reasoning_effort = 'high'",
                "reasoning_effort",
            ),
            ("openai_responses", "reasoning.effort = 'high'", "reasoning"),
        ] {
            let f = Fixture::new(if protocol == "openai_chat" {
                answer()
            } else {
                ResponseTemplate::new(200).set_body_json(json!({"output_text":"done"}))
            })
            .await;
            f.set_protocol(protocol);
            f.extend_config(&format!(
                "[profiles.backup.params]\neffort = 'low'\n[profiles.backup.params.extra]\nstream = false\n{settings}\n"
            ));
            let receipt = f.dispatch(&[JOB, OVERRIDE, &["--effort", "high"], extra].concat(), 0);
            let requests = f.server.received_requests().await.expect("requests");
            assert_eq!(requests.len(), 1);
            let raw = std::str::from_utf8(&requests[0].body).expect("raw request");
            // Check multiplicity before deserialization can collapse duplicate keys.
            for key in ["model", "stream", field] {
                assert_eq!(raw.matches(&format!("\"{key}\"")).count(), 1, "{raw}");
            }
            let body: Value = serde_json::from_str(raw).expect("request");
            assert_eq!(body["stream"], false);
            let effort = if field == "reasoning" {
                assert_eq!(raw.matches("\"effort\"").count(), 1, "{raw}");
                &body[field]["effort"]
            } else {
                &body[field]
            };
            assert_eq!(effort, "high");
            let ledger =
                fs::read_to_string(f.root.path().join("data/ledger.jsonl")).expect("ledger");
            let row: Value = serde_json::from_str(&ledger).expect("one record");
            for record in [&receipt["record"], &row] {
                assert_eq!(&record["labels"]["routing.applied_effort"], effort);
            }
        }
    }
}

async fn reject_duplicate_model(extra: &[&str]) {
    let f = Fixture::new(answer()).await;
    f.extend_config("[profiles.backup.params.extra]\nmodel = \"other\"\n");
    let output = f
        .command()
        .arg("check")
        .args(JOB)
        .args(OVERRIDE)
        .args(extra)
        .output()
        .expect("dispatch");
    let requests = f.server.received_requests().await.expect("requests");
    // A JSON map would collapse the duplicate keys and hide the conflict.
    assert!(
        requests.is_empty(),
        "unexpected raw bodies: {:?}",
        requests
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body))
            .collect::<Vec<_>>()
    );
    assert_eq!(output.status.code(), Some(2));
    let receipt: Value = serde_json::from_slice(&output.stdout).expect("error receipt");
    assert_eq!(receipt["status"], "error");
    assert!(
        receipt["error"]
            .as_str()
            .expect("message")
            .contains("params.extra.model")
    );
    assert_eq!(receipt["retryable"], false);
    assert!(receipt.get("dispatch_run_id").is_none());
    assert!(!f.root.path().join("data/ledger.jsonl").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn model_collision_is_rejected_before_send() {
    reject_duplicate_model(&[]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn model_collision_is_rejected_before_explicit_send() {
    reject_duplicate_model(&["--allow-explicit-harness"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn model_override_agrees_with_wire_receipt_and_cost() {
    for extra in [&[][..], &["--allow-explicit-harness"]] {
        let f = Fixture::new(answer()).await;
        f.extend_config(
            r#"
[cost.models.fixture]
input_per_mtok = 1.0
output_per_mtok = 2.0

[cost.models.other]
input_per_mtok = 10.0
output_per_mtok = 20.0
"#,
        );
        let receipt = f.dispatch(&[JOB, OVERRIDE, extra].concat(), 0);
        let requests = f.server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 1);
        let raw = std::str::from_utf8(&requests[0].body).expect("raw request");
        assert_eq!(raw.matches("\"model\"").count(), 1, "{raw}");
        let body: Value = serde_json::from_str(raw).expect("request");
        assert_eq!(body["model"], "fixture");
        assert_eq!(receipt["model"], body["model"]);
        let ledger = fs::read_to_string(f.root.path().join("data/ledger.jsonl")).expect("ledger");
        let row: Value = serde_json::from_str(&ledger).expect("one record");
        for record in [&receipt["record"], &row] {
            assert_eq!(record["target"]["model"], body["model"]);
            assert_eq!(record["cost_usd"], receipt["total_cost_usd"]);
        }
        // Three input and two output tokens at the requested model's rates.
        let cost = receipt["total_cost_usd"].as_f64().expect("estimate");
        assert!((cost - 0.000_007).abs() < 1e-12, "{cost}");
    }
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
