//! Hermetic HTTP acceptance tests for `POST /v1/decompose` on `vyane serve`.
//!
//! Spawns a real `vyane serve` subprocess against a local `wiremock` backend
//! with isolated configuration and data directories, verifying:
//! - Bearer authentication (`401`), loopback `Host`/`Origin`/`Sec-Fetch-Site`
//!   enforcement (`403`), method restriction (`405`), query-string rejection,
//!   and `#[serde(deny_unknown_fields)]` schema enforcement (`400`).
//! - Pre-execution validation of cyclic/unknown/self dependencies, empty tasks,
//!   out-of-range limits, and ASCII/Unicode/bidi control characters (`400`)
//!   with zero model calls, zero storage mutations, and zero prompt/secret echo.
//! - `dry_run: true` layered preview (`200`, `vyane-decompose.v1`) with zero
//!   model calls and zero storage files created.
//! - Live 2-layer and multi-layer execution against `wiremock`: default
//!   (`dependency_context` omitted) and `true` pass upstream outputs downstream,
//!   `dependency_context: false` keeps downstream prompts independent, ledger
//!   records stay frozen to `owner = "local"` and `sandbox = "read-only"`, and
//!   responses remain strictly allowlisted and redacted.

#![allow(clippy::unwrap_used)]

use crate::common;
use common::CommandEnvExt as _;

use std::collections::BTreeSet;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};
use std::time::{Duration, Instant, SystemTime};

use reqwest::header;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::matchers::{body_partial_json, body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TASK_CANARY: &str = "RAW_TOP_LEVEL_TASK_CANARY_9a1f";
const STEP_A_TASK: &str = "STEP_A_SUBTASK_PROMPT_CANARY_3b2c";
const STEP_B_TASK: &str = "STEP_B_SUBTASK_PROMPT_CANARY_7d4e";
const STEP_A_OUTPUT: &str = "upstream-step-a-output-55aa";
const STEP_B_OUTPUT: &str = "downstream-step-b-output-66bb";
const SECRET_CANARY: &str = "sk-test-secret-canary-do-not-echo-88cc";
const PATH_CANARY: &str = "HOST_PATH_CANARY_99dd";
const SYSTEM_CANARY: &str = "CUSTOM_SYSTEM_PROMPT_CANARY_11ee";
const RAW_RESPONSE_CANARY: &str = "PLANNER_RAW_RESPONSE_CANARY_22ff";
const UPSTREAM_ERROR_CANARY: &str = "UPSTREAM_PROVIDER_FAILURE_CANARY_4400";
const DEPENDENCY_HEADER: &str = "Results from earlier subtasks";
const API_KEY_ENV: &str = "VYANE_REST_DECOMPOSE_TEST_KEY";
const API_KEY_VALUE: &str = "sk-fixture-provider-secret-key-7711";

struct ServeFixture {
    server: MockServer,
    _root: TempDir,
    config_path: PathBuf,
    data_dir: PathBuf,
    addr: SocketAddr,
    token: String,
    client: reqwest::Client,
    child: Child,
}

impl Drop for ServeFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn reserve_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("read local addr");
    drop(listener);
    addr
}

fn chat_reply(content: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "id": "chatcmpl-rest-decompose",
        "model": "worker-model",
        "choices": [{
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 6 }
    }))
}

impl ServeFixture {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let root = common::private_tempdir();
        let home_dir = root.path().join("home");
        let config_dir = root.path().join("config");
        let data_dir = root.path().join("serve-data");
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();

        let config_path = config_dir.join("config.toml");
        fs::write(
            &config_path,
            format!(
                r#"
[providers.fixture]
base_url = "{uri}"
api_key_env = "{API_KEY_ENV}"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "worker-model"

[profiles.worker]
provider = "fixture"
protocol = "openai_chat"
harness = "none"
model = "worker-model"

[profiles.planner]
provider = "fixture"
protocol = "openai_chat"
harness = "none"
model = "planner-model"

[profiles.synth]
provider = "fixture"
protocol = "openai_chat"
harness = "none"
model = "synth-model"
"#,
                uri = server.uri()
            ),
        )
        .unwrap();

        let addr = reserve_loopback_addr();
        let mut command = StdCommand::new(assert_cmd::cargo::cargo_bin("vyane"));
        command
            .env_clear()
            .preserve_llvm_profile_file()
            .env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("XDG_CONFIG_HOME", &config_dir)
            .env("XDG_DATA_HOME", &data_dir)
            .env("VYANE_DATA_DIR", &data_dir)
            .env("NO_COLOR", "1")
            .env(API_KEY_ENV, API_KEY_VALUE)
            .current_dir(root.path())
            .arg("--config")
            .arg(&config_path)
            .args(["serve", "--addr", &addr.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for key in ["SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let mut child = command.spawn().expect("spawn vyane serve");

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();

        let token_path = data_dir.join("serve.token");
        let health_url = format!("http://{addr}/v1/health");
        let deadline = Instant::now() + Duration::from_secs(15);
        let token = loop {
            if let Ok(raw) = fs::read_to_string(&token_path) {
                let candidate = raw.trim().to_owned();
                if !candidate.is_empty()
                    && client
                        .get(&health_url)
                        .bearer_auth(&candidate)
                        .send()
                        .await
                        .is_ok_and(|resp| resp.status().is_success())
                {
                    break candidate;
                }
            }
            if let Some(status) = child.try_wait().unwrap() {
                panic!("vyane serve exited early with {status}");
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for vyane serve on {addr}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        };

        Self {
            server,
            _root: root,
            config_path,
            data_dir,
            addr,
            token,
            client,
            child,
        }
    }

    fn url(&self, route: &str) -> String {
        format!("http://{}{route}", self.addr)
    }

    async fn post_json(&self, payload: &Value) -> (reqwest::StatusCode, Value, String) {
        let resp = self
            .client
            .post(self.url("/v1/decompose"))
            .bearer_auth(&self.token)
            .json(payload)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap_or_else(|err| {
            panic!("expected JSON response (status {status}): {err}: {text}")
        });
        self.assert_redacted(&text);
        (status, parsed, text)
    }

    fn assert_redacted(&self, wire: &str) {
        let data_dir_str = self.data_dir.display().to_string();
        let config_str = self.config_path.display().to_string();
        let server_uri = self.server.uri();
        for forbidden in [
            TASK_CANARY,
            STEP_A_TASK,
            STEP_B_TASK,
            SECRET_CANARY,
            PATH_CANARY,
            SYSTEM_CANARY,
            RAW_RESPONSE_CANARY,
            UPSTREAM_ERROR_CANARY,
            API_KEY_VALUE,
            self.token.as_str(),
            data_dir_str.as_str(),
            config_str.as_str(),
            server_uri.as_str(),
        ] {
            assert!(
                !wire.contains(forbidden),
                "HTTP response leaked `{forbidden}`: {wire}"
            );
        }
    }

    async fn mock_bodies(&self) -> Vec<String> {
        self.server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .map(|req| String::from_utf8_lossy(&req.body).into_owned())
            .collect()
    }
}

/// Snapshot every file/directory under `dir` with its byte length and mtime.
fn storage_snapshot(dir: &Path) -> Vec<(PathBuf, bool, u64, SystemTime)> {
    let mut entries = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(read_dir) = fs::read_dir(&current) else {
            continue;
        };
        for entry in read_dir {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            }
            entries.push((
                entry.path(),
                meta.is_dir(),
                meta.len(),
                meta.modified().unwrap(),
            ));
        }
    }
    entries.sort();
    entries
}

fn subtask(name: &str, depends_on: &[&str]) -> Value {
    json!({
        "name": name,
        "task": format!("{STEP_A_TASK} {SECRET_CANARY} step-{name}"),
        "depends_on": depends_on,
    })
}

/// Out-of-order diamond DAG: `root -> (left, right) -> merge`.
fn diamond_plan() -> Value {
    json!({
        "should_decompose": true,
        "raw_response": RAW_RESPONSE_CANARY,
        "subtasks": [
            {
                "name": "merge",
                "task": format!("{STEP_B_TASK} merge"),
                "depends_on": ["right", "left", "left"]
            },
            {
                "name": "right",
                "task": format!("{STEP_A_TASK} right"),
                "depends_on": ["root"]
            },
            {
                "name": "left",
                "task": format!("{STEP_A_TASK} left"),
                "depends_on": ["root"]
            },
            {
                "name": "root",
                "task": format!("{STEP_A_TASK} root")
            }
        ]
    })
}

fn two_layer_plan() -> Value {
    json!({
        "should_decompose": true,
        "raw_response": RAW_RESPONSE_CANARY,
        "subtasks": [
            {
                "name": "step-b",
                "task": STEP_B_TASK,
                "depends_on": ["step-a"]
            },
            {
                "name": "step-a",
                "task": STEP_A_TASK
            }
        ]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_loopback_and_unknown_fields_are_enforced_before_execution() {
    let fixture = ServeFixture::start().await;
    let before = storage_snapshot(&fixture.data_dir);
    let valid_dry_run = json!({
        "task": TASK_CANARY,
        "plan": two_layer_plan(),
        "dry_run": true
    });

    // 1. Missing or wrong bearer token -> 401.
    let no_auth = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let wrong_auth = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .bearer_auth("wrong-bearer-token")
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let basic_auth = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(basic_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Non-loopback Host / Origin / cross-site Sec-Fetch-Site -> 403.
    let bad_host = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .bearer_auth(&fixture.token)
        .header(header::HOST, "attacker.example:9721")
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), reqwest::StatusCode::FORBIDDEN);

    let bad_origin = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .bearer_auth(&fixture.token)
        .header(header::ORIGIN, "https://evil.example")
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    let cross_site = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .bearer_auth(&fixture.token)
        .header("sec-fetch-site", "cross-site")
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

    // 3. Wrong HTTP method -> 405; unexpected query string -> 400.
    let get_resp = fixture
        .client
        .get(fixture.url("/v1/decompose"))
        .bearer_auth(&fixture.token)
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);

    let query_resp = fixture
        .client
        .post(fixture.url("/v1/decompose?debug=true"))
        .bearer_auth(&fixture.token)
        .json(&valid_dry_run)
        .send()
        .await
        .unwrap();
    assert_eq!(query_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 4. Malformed JSON and unknown JSON fields (workdir, sandbox, system, owner, etc.) -> 400.
    let malformed = fixture
        .client
        .post(fixture.url("/v1/decompose"))
        .bearer_auth(&fixture.token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(format!("{{\"task\": \"{SECRET_CANARY}\""))
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status(), reqwest::StatusCode::BAD_REQUEST);
    let malformed_text = malformed.text().await.unwrap();
    fixture.assert_redacted(&malformed_text);

    let forbidden_payloads = [
        json!({"task": TASK_CANARY, "target": "worker", "workdir": PATH_CANARY}),
        json!({"task": TASK_CANARY, "target": "worker", "sandbox": "write"}),
        json!({"task": TASK_CANARY, "target": "worker", "sandbox": "full"}),
        json!({"task": TASK_CANARY, "target": "worker", "system": SYSTEM_CANARY}),
        json!({"task": TASK_CANARY, "target": "worker", "owner": "someone-else"}),
        json!({"task": TASK_CANARY, "target": "worker", "session": "s1"}),
        json!({"task": TASK_CANARY, "target": "worker", "timeout_secs": 30}),
        json!({"task": TASK_CANARY, "target": "worker", "unknown_field": SECRET_CANARY}),
        json!({
            "task": TASK_CANARY,
            "target": "worker",
            "plan": {
                "subtasks": [{"name": "a", "task": STEP_A_TASK}],
                "extra_plan_key": SECRET_CANARY
            }
        }),
        json!({
            "task": TASK_CANARY,
            "target": "worker",
            "plan": {
                "subtasks": [{"name": "a", "task": STEP_A_TASK, "workdir": PATH_CANARY}]
            }
        }),
        json!({
            "task": TASK_CANARY,
            "target": "worker",
            "plan": two_layer_plan(),
            "dependency_context": "no"
        }),
    ];

    for payload in &forbidden_payloads {
        let (status, body, _) = fixture.post_json(payload).await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{payload}");
        assert_eq!(body["code"], "invalid_request", "{payload}");
        assert_eq!(body["error"], "invalid decompose request", "{payload}");
    }

    assert!(
        fixture.mock_bodies().await.is_empty(),
        "rejected requests must never invoke a model"
    );
    assert_eq!(
        storage_snapshot(&fixture.data_dir),
        before,
        "rejected requests must not touch storage"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_plans_and_bounds_return_400_with_zero_model_calls_and_no_echo() {
    let fixture = ServeFixture::start().await;
    let before = storage_snapshot(&fixture.data_dir);

    let cyclic = json!({"subtasks": [subtask("a", &["b"]), subtask("b", &["a"])]});
    let unknown_dep = json!({"subtasks": [subtask("a", &["ghost"])]});
    let self_dep = json!({"subtasks": [subtask("a", &["a"])]});
    let duplicate = json!({"subtasks": [subtask("a", &[]), subtask("a", &[])]});
    let ascii_control = json!({"subtasks": [subtask("bad\u{0007}name", &[])]});
    let bidi_override = json!({"subtasks": [subtask("bad\u{202e}name", &[])]});
    let bidi_isolate = json!({"subtasks": [subtask("\u{2066}iso\u{2069}", &[])]});
    let empty_subtask_name = json!({"subtasks": [subtask("   ", &[])]});
    let long_subtask_name = json!({"subtasks": [subtask(&"n".repeat(129), &[])]});
    let empty_subtask_task = json!({"subtasks": [{"name": "a", "task": "   "}]});
    let long_subtask_task = json!({"subtasks": [{"name": "a", "task": "t".repeat(16_385)}]});
    let too_many_subtasks = json!({
        "subtasks": (0..17).map(|idx| subtask(&format!("s{idx}"), &[])).collect::<Vec<_>>()
    });
    let bad_provider_bidi = json!({
        "subtasks": [{"name": "a", "task": STEP_A_TASK, "provider": "auto\u{202e}"}]
    });

    let cases: Vec<(Value, &str)> = vec![
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": cyclic}),
            "cyclic_dependency",
        ),
        (
            json!({"plan": {"subtasks": [subtask("a", &["b"]), subtask("b", &["a"])]}, "dry_run": true}),
            "cyclic_dependency",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": unknown_dep}),
            "unknown_dependency",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": self_dep}),
            "self_dependency",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": duplicate}),
            "duplicate_subtask_name",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": {"subtasks": []}}),
            "empty_plan",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": ascii_control}),
            "subtask_name_control_char",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": bidi_override}),
            "subtask_name_control_char",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": bidi_isolate}),
            "subtask_name_control_char",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": empty_subtask_name}),
            "empty_subtask_name",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": long_subtask_name}),
            "subtask_name_too_long",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": empty_subtask_task}),
            "empty_subtask_task",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": long_subtask_task}),
            "subtask_task_too_long",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": too_many_subtasks}),
            "too_many_subtasks",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": diamond_plan(), "max_subtasks": 3}),
            "too_many_subtasks",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": diamond_plan(), "max_layers": 2}),
            "too_many_layers",
        ),
        (
            json!({"task": "   ", "target": "worker", "plan": two_layer_plan()}),
            "empty_task",
        ),
        (
            json!({"task": "", "plan": two_layer_plan(), "dry_run": true}),
            "empty_task",
        ),
        (json!({"target": "worker"}), "empty_task"),
        (
            json!({"task": "x".repeat(65_537), "target": "worker"}),
            "task_too_long",
        ),
        (
            json!({"task": TASK_CANARY, "plan": two_layer_plan()}),
            "missing_target",
        ),
        (
            json!({"task": TASK_CANARY, "dry_run": true}),
            "missing_plan",
        ),
        (
            json!({"task": TASK_CANARY, "target": format!("worker/{SECRET_CANARY} bad")}),
            "invalid_target",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker\u{202e}"}),
            "invalid_target",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "planner": ""}),
            "invalid_target",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "synthesizer": "a\nb"}),
            "invalid_target",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "plan": bad_provider_bidi}),
            "invalid_provider",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_subtasks": 0}),
            "invalid_max_subtasks",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_subtasks": 17}),
            "invalid_max_subtasks",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_layers": 0}),
            "invalid_max_layers",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_layers": 9}),
            "invalid_max_layers",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_concurrency": 0}),
            "invalid_concurrency",
        ),
        (
            json!({"task": TASK_CANARY, "target": "worker", "max_concurrency": 9}),
            "invalid_concurrency",
        ),
    ];

    for (payload, expected_code) in cases {
        let (status, body, _) = fixture.post_json(&payload).await;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "{expected_code}: {body}"
        );
        assert_eq!(body["code"], expected_code, "{body}");
        let err_msg = body["error"].as_str().unwrap();
        assert!(!err_msg.is_empty() && err_msg.len() < 160, "{body}");
    }

    assert!(
        fixture.mock_bodies().await.is_empty(),
        "validation failures must invoke zero model calls"
    );
    assert!(
        !fixture.data_dir.join("ledger.jsonl").exists(),
        "validation failures must not create ledger.jsonl"
    );
    assert_eq!(
        storage_snapshot(&fixture.data_dir),
        before,
        "validation failures must leave storage untouched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dry_run_returns_exact_preview_with_zero_model_calls_and_zero_storage_files() {
    let fixture = ServeFixture::start().await;
    let before = storage_snapshot(&fixture.data_dir);

    let (status_a, preview_a, wire_a) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "plan": diamond_plan(),
            "dry_run": true
        }))
        .await;
    let (status_b, preview_b, wire_b) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "plan": diamond_plan(),
            "dry_run": true,
            "dependency_context": false
        }))
        .await;

    assert_eq!(status_a, reqwest::StatusCode::OK);
    assert_eq!(status_b, reqwest::StatusCode::OK);
    assert_eq!(wire_a, wire_b, "dry_run preview must be deterministic");
    assert_eq!(preview_a["schema"], "vyane-decompose.v1");
    assert_eq!(preview_a["mode"], "dry_run");
    assert_eq!(preview_a["status"], "valid");
    assert_eq!(preview_a["plan_source"], "provided");
    assert_eq!(preview_a["subtask_count"], 4);
    assert_eq!(preview_a["layer_count"], 3);
    assert_eq!(
        preview_a["layers"],
        json!([["root"], ["left", "right"], ["merge"]])
    );
    assert_eq!(
        preview_a["subtasks"],
        json!([
            {"name": "root", "layer": 0, "provider": "auto", "depends_on": []},
            {"name": "left", "layer": 1, "provider": "auto", "depends_on": ["root"]},
            {"name": "right", "layer": 1, "provider": "auto", "depends_on": ["root"]},
            {"name": "merge", "layer": 2, "provider": "auto", "depends_on": ["left", "right"]}
        ])
    );
    assert_eq!(preview_a, preview_b);

    assert!(
        fixture.mock_bodies().await.is_empty(),
        "dry_run must make zero model calls"
    );
    assert!(
        !fixture.data_dir.join("ledger.jsonl").exists(),
        "dry_run must create zero ledger files"
    );
    assert_eq!(
        storage_snapshot(&fixture.data_dir),
        before,
        "dry_run must create zero storage files"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_two_layer_plan_forwards_or_omits_dependency_context_and_freezes_local_readonly() {
    let fixture = ServeFixture::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "worker-model"})))
        .and(body_string_contains(STEP_A_TASK))
        .respond_with(chat_reply(STEP_A_OUTPUT))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "worker-model"})))
        .and(body_string_contains(STEP_B_TASK))
        .respond_with(chat_reply(STEP_B_OUTPUT))
        .mount(&fixture.server)
        .await;

    // 1. Default (`dependency_context` omitted) forwards upstream output to downstream subtask.
    let (status_default, body_default, _) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "target": "worker",
            "plan": two_layer_plan()
        }))
        .await;
    assert_eq!(status_default, reqwest::StatusCode::OK);
    assert_eq!(body_default["schema"], "vyane-decompose.v1");
    assert_eq!(body_default["mode"], "run");
    assert_eq!(body_default["status"], "completed");
    assert_eq!(body_default["plan_source"], "provided");
    assert_eq!(body_default["layer_count"], 2);
    assert_eq!(body_default["completed_layers"], 2);
    assert_eq!(body_default["layers"], json!([["step-a"], ["step-b"]]));
    assert_eq!(
        body_default["subtasks"],
        json!([
            {
                "name": "step-a",
                "layer": 0,
                "target": "worker",
                "status": {"state": "succeeded"},
                "output": STEP_A_OUTPUT
            },
            {
                "name": "step-b",
                "layer": 1,
                "target": "worker",
                "status": {"state": "succeeded"},
                "output": STEP_B_OUTPUT
            }
        ])
    );

    // Verify exact allowlisted top-level and per-subtask keys.
    let top_keys: BTreeSet<&str> = body_default
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_keys,
        BTreeSet::from([
            "completed_layers",
            "layer_count",
            "layers",
            "mode",
            "plan_source",
            "schema",
            "status",
            "subtasks",
        ])
    );
    for entry in body_default["subtasks"].as_array().unwrap() {
        let keys: BTreeSet<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["layer", "name", "output", "status", "target"])
        );
    }

    let first_bodies = fixture.mock_bodies().await;
    assert_eq!(first_bodies.len(), 2, "step-a then step-b");
    assert!(first_bodies[0].contains(STEP_A_TASK));
    assert!(!first_bodies[0].contains(STEP_A_OUTPUT));
    assert!(!first_bodies[0].contains(DEPENDENCY_HEADER));
    assert!(first_bodies[1].contains(STEP_B_TASK));
    assert!(
        first_bodies[1].contains(STEP_A_OUTPUT),
        "default dependency_context must pass upstream output to step-b"
    );
    assert!(first_bodies[1].contains(DEPENDENCY_HEADER));
    assert!(first_bodies[1].contains("### step-a"));

    // 2. `dependency_context: false` omits upstream output from downstream subtask while preserving layer order.
    let (status_isolated, body_isolated, _) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "target": "worker",
            "plan": two_layer_plan(),
            "dependency_context": false
        }))
        .await;
    assert_eq!(status_isolated, reqwest::StatusCode::OK);
    assert_eq!(body_isolated["status"], "completed");
    assert_eq!(body_isolated["layers"], json!([["step-a"], ["step-b"]]));

    let all_bodies = fixture.mock_bodies().await;
    assert_eq!(all_bodies.len(), 4, "two more calls in layer order");
    assert!(all_bodies[2].contains(STEP_A_TASK));
    assert!(all_bodies[3].contains(STEP_B_TASK));
    assert!(
        !all_bodies[3].contains(STEP_A_OUTPUT),
        "dependency_context=false must omit upstream output from step-b"
    );
    assert!(
        !all_bodies[3].contains(DEPENDENCY_HEADER),
        "dependency_context=false must omit dependency context header"
    );

    // 3. Durable ledger rows prove execution is frozen to `owner = "local"` and `sandbox = "read-only"`.
    let ledger_text = fs::read_to_string(fixture.data_dir.join("ledger.jsonl")).unwrap();
    let ledger_rows: Vec<Value> = ledger_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(ledger_rows.len(), 4);
    for row in &ledger_rows {
        assert_eq!(row["owner"], "local");
        assert_eq!(row["sandbox"], "read-only");
        assert!(row["workdir"].is_null());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planner_synthesizer_and_failed_subtask_stay_strictly_redacted() {
    let fixture = ServeFixture::start().await;

    let planned = json!({
        "should_decompose": true,
        "subtasks": [
            {"name": "p1", "task": STEP_A_TASK},
            {"name": "p2", "task": STEP_B_TASK, "depends_on": ["p1"]}
        ]
    })
    .to_string();

    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "planner-model"})))
        .respond_with(chat_reply(&planned))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "worker-model"})))
        .and(body_string_contains(STEP_A_TASK))
        .respond_with(chat_reply(STEP_A_OUTPUT))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "worker-model"})))
        .and(body_string_contains(STEP_B_TASK))
        .respond_with(chat_reply(STEP_B_OUTPUT))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "synth-model"})))
        .respond_with(chat_reply("synthesized-final-output"))
        .mount(&fixture.server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(json!({"model": "worker-model"})))
        .and(body_string_contains("TRIGGER_FAIL_STEP"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": { "message": UPSTREAM_ERROR_CANARY }
        })))
        .mount(&fixture.server)
        .await;

    // 1. Planner + worker layers + synthesizer end-to-end.
    let (status, report, _) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "planner": "planner",
            "target": "worker",
            "synthesizer": "synth",
            "max_subtasks": 4,
            "max_layers": 3,
            "max_concurrency": 2
        }))
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(report["plan_source"], "planner");
    assert_eq!(report["status"], "completed");
    assert_eq!(report["layers"], json!([["p1"], ["p2"]]));
    assert_eq!(report["merged_output"], "synthesized-final-output");

    // 2. Upstream failure in layer 0 stops before layer 1 and never leaks upstream error text.
    let (fail_status, fail_report, _) = fixture
        .post_json(&json!({
            "task": TASK_CANARY,
            "target": "worker",
            "synthesizer": "synth",
            "plan": {
                "subtasks": [
                    {"name": "first", "task": format!("TRIGGER_FAIL_STEP {SECRET_CANARY}")},
                    {"name": "second", "task": STEP_B_TASK, "depends_on": ["first"]}
                ]
            }
        }))
        .await;
    assert_eq!(fail_status, reqwest::StatusCode::OK);
    assert_eq!(fail_report["status"], "subtask_failed");
    assert_eq!(fail_report["completed_layers"], 0);
    assert_eq!(
        fail_report["subtasks"][0]["status"],
        json!({"state": "failed", "fault": "unavailable"})
    );
    assert!(fail_report["subtasks"][0].get("output").is_none());
    assert_eq!(
        fail_report["subtasks"][1]["status"],
        json!({"state": "skipped"})
    );
    assert!(fail_report.get("merged_output").is_none());
}
