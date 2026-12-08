//! Live `vyane_decompose` coverage: schema, strict plan checks, dry-run
//! preview, redaction, and layered execution through the service runner.

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::{ServiceExt as _, model::CallToolRequestParams, service::RunningService};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vyane_mcp::VyaneMcpServer;
use vyane_service::{StoragePaths, VyaneService};

const TASK_CANARY: &str = "DECOMPOSE_TASK_should_not_leak";
const SUBTASK_CANARY: &str = "SUBTASK_BODY_should_not_leak";
const SECRET_CANARY: &str = "sk-live-9e8d7c6b5a4f3e2d1c0b";
const PATH_CANARY: &str = "CANARY_WORKDIR_VALUE";
const SYSTEM_CANARY: &str = "CANARY_SYSTEM_PROMPT";
const FAIL_MARKER: &str = "FAIL_THIS_STEP";
const PLAN_CYCLE_MARKER: &str = "PLAN_A_CYCLE";

/// Chat stub. Every reply is chosen from the request body and never echoes it.
struct StepServer {
    base_url: String,
    steps: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StepServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StepServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let steps = Arc::new(Mutex::new(Vec::new()));
        let steps_task = Arc::clone(&steps);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let steps = Arc::clone(&steps_task);
                tokio::spawn(async move {
                    let _ = answer(socket, steps).await;
                });
            }
        });
        Self {
            base_url: format!("http://{address}/v1"),
            steps,
            task,
        }
    }

    fn steps(&self) -> Vec<String> {
        self.steps.lock().unwrap().clone()
    }
}

/// Returns the step label recorded for the request and the reply text.
fn reply(body: &str) -> (String, String) {
    if body.contains("structured decomposition plan") {
        let plan = if body.contains(PLAN_CYCLE_MARKER) {
            json!({"should_decompose": true, "subtasks": [
                {"name": "x", "task": "run step-x", "depends_on": ["y"]},
                {"name": "y", "task": "run step-y", "depends_on": ["x"]}
            ]})
        } else {
            json!({"should_decompose": true, "subtasks": [
                {"name": "p1", "task": "run step-p1"},
                {"name": "p2", "task": "run step-p2", "depends_on": ["p1"]}
            ]})
        };
        return ("plan".to_owned(), plan.to_string());
    }
    if body.contains("Synthesize the results") {
        return ("merge".to_owned(), "merged answer".to_owned());
    }
    let name = ["a", "b", "c", "d", "p1", "p2"]
        .into_iter()
        .find(|name| {
            body.contains(&format!("step-{name}\\n")) || body.contains(&format!("step-{name}\""))
        })
        .unwrap_or("unknown");
    if body.contains(FAIL_MARKER) {
        return (name.to_owned(), String::new());
    }
    let mut text = format!("result-{name}");
    for dependency in ["a", "b", "c"] {
        if body.contains(&format!("result-{dependency}")) {
            text.push_str(&format!(" saw-{dependency}"));
        }
    }
    (name.to_owned(), text)
}

async fn answer(mut socket: TcpStream, steps: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let body = tokio::time::timeout(Duration::from_secs(5), read_body(&mut socket))
        .await
        .ok()
        .flatten();
    let Some(body) = body else {
        return Ok(());
    };
    let (label, content) = reply(&body);
    steps.lock().unwrap().push(label);
    let payload = json!({
        "id": "chatcmpl-decompose",
        "model": "model-a",
        "choices": [{
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
    })
    .to_string();
    let header = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        payload.len()
    );
    socket.write_all(header.as_bytes()).await?;
    socket.write_all(payload.as_bytes()).await?;
    socket.shutdown().await
}

async fn read_body(socket: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 8192];
    loop {
        let read = socket.read(&mut tmp).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..read]);
        if buf.len() > 1024 * 1024 {
            return None;
        }
        let Some(header_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]);
        let mut content_length = None;
        for line in headers.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
        let content_length = content_length?;
        let body_at = header_end + 4;
        if buf.len() >= body_at + content_length {
            return Some(
                String::from_utf8_lossy(&buf[body_at..body_at + content_length]).into_owned(),
            );
        }
    }
}

fn service_for(root: &std::path::Path, base_url: &str) -> VyaneService {
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            [providers.local]
            base_url = "{base_url}"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "model-a"

            [profiles.default]
            provider = "local"
            model = "model-a"
            "#
        ),
    )
    .unwrap();
    let loaded = vyane_service::load_config(Some(&config)).unwrap();
    VyaneService::from_loaded_with_paths(loaded, StoragePaths::from_data_dir(root.join("data")))
        .unwrap()
}

async fn connect(
    service: VyaneService,
) -> anyhow::Result<(
    RunningService<rmcp::RoleClient, ()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
)> {
    let (server_transport, client_transport) = tokio::io::duplex(512 * 1024);
    let server = VyaneMcpServer::new(service);
    let handle = tokio::spawn(async move {
        server.serve(server_transport).await?.waiting().await?;
        Ok(())
    });
    let client = <() as rmcp::ServiceExt<rmcp::RoleClient>>::serve((), client_transport).await?;
    Ok((client, handle))
}

async fn call(
    client: &RunningService<rmcp::RoleClient, ()>,
    arguments: Value,
) -> anyhow::Result<(Value, String)> {
    let result = client
        .call_tool(
            CallToolRequestParams::new("vyane_decompose")
                .with_arguments(arguments.as_object().unwrap().clone()),
        )
        .await?;
    assert_ne!(result.is_error, Some(true));
    let wire = serde_json::to_string(&result)?;
    let text = serde_json::to_value(&result)?["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    Ok((serde_json::from_str(&text)?, wire + &text))
}

fn assert_secret_free(wire: &str) {
    for canary in [
        TASK_CANARY,
        SUBTASK_CANARY,
        SECRET_CANARY,
        PATH_CANARY,
        SYSTEM_CANARY,
        "run step-",
    ] {
        assert!(!wire.contains(canary), "leaked {canary} in {wire}");
    }
}

fn subtask(name: &str, depends_on: &[&str]) -> Value {
    json!({
        "name": name,
        "task": format!("{SUBTASK_CANARY} {SECRET_CANARY} run step-{name}"),
        "depends_on": depends_on,
    })
}

/// a -> (b, c) -> d
fn diamond() -> Value {
    json!({"subtasks": [
        subtask("d", &["b", "c"]),
        subtask("c", &["a"]),
        subtask("b", &["a"]),
        subtask("a", &[]),
    ]})
}

#[tokio::test]
async fn tools_list_registers_decompose_without_path_or_prompt_fields() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let service = service_for(root.path(), "https://example.invalid/v1");
    let (client, handle) = connect(service).await?;
    let tools = client.list_all_tools().await?;
    assert_eq!(tools.len(), 13);
    let tool = tools
        .iter()
        .find(|tool| tool.name == "vyane_decompose")
        .expect("vyane_decompose");
    let schema = serde_json::to_value(&tool.input_schema)?;
    assert_eq!(schema["additionalProperties"], false);
    assert!(schema.get("required").is_none(), "{schema}");
    let properties = schema["properties"].as_object().unwrap();
    let mut names = properties.keys().cloned().collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        [
            "dependency_context",
            "dry_run",
            "max_concurrency",
            "max_layers",
            "max_subtasks",
            "plan",
            "planner",
            "synthesizer",
            "target",
            "task"
        ]
    );
    for absent in ["workdir", "system", "sandbox", "session", "timeout_secs"] {
        assert!(properties.get(absent).is_none(), "{absent}");
    }
    assert_eq!(properties["max_concurrency"]["maximum"], 8);
    assert_eq!(properties["max_layers"]["maximum"], 8);
    assert_eq!(properties["max_subtasks"]["maximum"], 16);
    let dependency_context = properties["dependency_context"].to_string();
    assert!(
        dependency_context.contains("boolean"),
        "{dependency_context}"
    );
    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn dry_run_previews_a_diamond_without_calling_a_model() -> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({"task": TASK_CANARY, "plan": diamond(), "dry_run": true}),
    )
    .await?;
    assert_eq!(payload["schema"], "vyane-decompose.v1", "{payload}");
    assert_eq!(payload["mode"], "dry_run", "{payload}");
    assert_eq!(payload["status"], "valid", "{payload}");
    assert_eq!(payload["plan_source"], "provided");
    assert_eq!(payload["subtask_count"], 4);
    assert_eq!(payload["layer_count"], 3);
    assert_eq!(payload["layers"], json!([["a"], ["b", "c"], ["d"]]));
    assert_eq!(payload["subtasks"][3]["name"], "d");
    assert_eq!(payload["subtasks"][3]["layer"], 2);
    assert_eq!(payload["subtasks"][3]["provider"], "auto");
    assert_eq!(payload["subtasks"][3]["depends_on"], json!(["b", "c"]));
    assert!(payload.get("operation_status").is_none());
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(server.steps().is_empty(), "dry_run must not call a model");
    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn invalid_arguments_and_plans_fail_closed_without_any_step() -> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;

    let cycle = json!({"subtasks": [subtask("a", &["b"]), subtask("b", &["a"])]});
    let unknown = json!({"subtasks": [subtask("a", &["ghost"])]});
    let duplicate = json!({"subtasks": [subtask("a", &[]), subtask("a", &[])]});
    let self_dependency = json!({"subtasks": [subtask("a", &["a"])]});
    let control_name = json!({"subtasks": [subtask("bad\u{7}name", &[])]});
    let bidi_name = json!({"subtasks": [subtask("bad\u{202e}name", &[])]});
    let empty_body = json!({"subtasks": [{"name": "a", "task": "   "}]});
    let oversized = json!({
        "subtasks": (0..17).map(|index| subtask(&format!("s{index}"), &[])).collect::<Vec<_>>()
    });
    let cases = [
        (
            json!({"target": "default", "plan": cycle}),
            "cyclic_dependency",
        ),
        (
            json!({"target": "default", "plan": unknown}),
            "unknown_dependency",
        ),
        (
            json!({"target": "default", "plan": duplicate}),
            "duplicate_subtask_name",
        ),
        (
            json!({"target": "default", "plan": self_dependency}),
            "self_dependency",
        ),
        (
            json!({"target": "default", "plan": control_name}),
            "subtask_name_control_char",
        ),
        (
            json!({"target": "default", "plan": bidi_name}),
            "subtask_name_control_char",
        ),
        (
            json!({"target": "default", "plan": empty_body}),
            "empty_subtask_task",
        ),
        (
            json!({"target": "default", "plan": {"subtasks": []}}),
            "empty_plan",
        ),
        (
            json!({"target": "default", "plan": oversized}),
            "too_many_subtasks",
        ),
        (
            json!({"target": "default", "plan": diamond(), "max_layers": 2}),
            "too_many_layers",
        ),
        (
            json!({"target": "default", "plan": diamond(), "max_subtasks": 3}),
            "too_many_subtasks",
        ),
        (
            json!({"plan": cycle_for_dry_run(), "dry_run": true}),
            "cyclic_dependency",
        ),
        (
            json!({"dry_run": true, "task": TASK_CANARY}),
            "dry_run requires a plan",
        ),
        (json!({"plan": diamond()}), "requires a target"),
        (json!({"target": "default"}), "requires a task"),
        (json!({"target": "default", "task": "   "}), "task is empty"),
        (
            json!({"target": "default", "task": "x".repeat(64 * 1024 + 1)}),
            "task is too long",
        ),
        (
            json!({"target": "two words", "task": TASK_CANARY}),
            "target",
        ),
        (json!({"target": "", "task": TASK_CANARY}), "target"),
        (
            json!({"target": "default", "task": TASK_CANARY, "planner": "a\nb"}),
            "target",
        ),
        (
            json!({"target": "default", "task": TASK_CANARY, "max_concurrency": 0}),
            "max_concurrency",
        ),
        (
            json!({"target": "default", "task": TASK_CANARY, "max_concurrency": 9}),
            "max_concurrency",
        ),
        (
            json!({"target": "default", "task": TASK_CANARY, "max_subtasks": 17}),
            "max_subtasks",
        ),
        (
            json!({"target": "default", "task": TASK_CANARY, "max_layers": 0}),
            "max_layers",
        ),
        (
            json!({
                "target": "default",
                "task": TASK_CANARY,
                "workdir": format!("C:\\{PATH_CANARY}"),
                "system": SYSTEM_CANARY
            }),
            "schema",
        ),
        (
            json!({
                "target": "default",
                "plan": {"subtasks": [{"name": "a", "task": SECRET_CANARY, "workdir": PATH_CANARY}]}
            }),
            "schema",
        ),
        (
            json!({"target": "default", "plan": two_layers(), "dependency_context": "no"}),
            "schema",
        ),
        (
            json!({
                "target": "default",
                "plan": two_layers(),
                "dependency_contexts": false,
                "system": SYSTEM_CANARY
            }),
            "schema",
        ),
    ];
    for (arguments, expected) in cases {
        let (payload, wire) = call(&client, arguments).await?;
        assert_eq!(payload["status"], "error", "{payload}");
        assert_eq!(payload["error"]["code"], "invalid_argument", "{payload}");
        let message = payload["error"]["message"].as_str().unwrap();
        assert!(message.contains(expected), "{expected}: {payload}");
        assert!(message.len() < 200);
        assert_secret_free(&wire);
        assert!(!wire.contains(&root_canary), "{wire}");
    }
    assert!(server.steps().is_empty(), "invalid input must not dispatch");

    client.cancel().await?;
    handle.await??;
    Ok(())
}

fn cycle_for_dry_run() -> Value {
    json!({"subtasks": [subtask("a", &["b"]), subtask("b", &["a"])]})
}

#[tokio::test]
async fn diamond_runs_in_layers_and_merges_without_leaking_inputs() -> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({
            "task": TASK_CANARY,
            "target": "default",
            "synthesizer": "local/model-a",
            "plan": diamond(),
            "max_concurrency": 2
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["mode"], "run", "{payload}");
    assert_eq!(payload["status"], "completed", "{payload}");
    assert_eq!(payload["plan_source"], "provided");
    assert_eq!(payload["layer_count"], 3);
    assert_eq!(payload["completed_layers"], 3);
    assert_eq!(payload["detail_omitted"], false);
    assert_eq!(payload["layers"], json!([["a"], ["b", "c"], ["d"]]));
    let subtasks = payload["subtasks"].as_array().unwrap();
    let names: Vec<_> = subtasks
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a", "b", "c", "d"]);
    for outcome in subtasks {
        assert_eq!(outcome["status"]["state"], "succeeded", "{payload}");
        assert_eq!(outcome["target"], "default");
        assert!(outcome.get("task").is_none());
    }
    assert_eq!(subtasks[1]["output"], "result-b saw-a");
    assert_eq!(subtasks[3]["output"], "result-d saw-b saw-c");
    assert_eq!(payload["merged_output"], "merged answer");
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(!wire.contains(&server.base_url), "{wire}");

    let steps = server.steps();
    assert_eq!(steps.len(), 5, "{steps:?}");
    assert_eq!(steps[0], "a");
    let mut middle = steps[1..3].to_vec();
    middle.sort();
    assert_eq!(middle, ["b", "c"]);
    assert_eq!(steps[3], "d");
    assert_eq!(steps[4], "merge");

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn failed_layer_blocks_later_layers_and_the_merge() -> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let mut failing_b = subtask("b", &["a"]);
    failing_b["task"] = json!(format!("{SUBTASK_CANARY} {FAIL_MARKER} run step-b"));
    let plan = json!({"subtasks": [
        subtask("a", &[]),
        failing_b,
        subtask("c", &["a"]),
        subtask("d", &["b", "c"]),
    ]});
    let (payload, wire) = call(
        &client,
        json!({
            "task": TASK_CANARY,
            "target": "default",
            "synthesizer": "default",
            "plan": plan
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["status"], "subtask_failed", "{payload}");
    assert_eq!(payload["completed_layers"], 1);
    let subtasks = payload["subtasks"].as_array().unwrap();
    assert_eq!(subtasks[0]["status"]["state"], "succeeded");
    assert_eq!(subtasks[1]["name"], "b");
    assert_eq!(subtasks[1]["status"]["state"], "failed", "{payload}");
    assert!(subtasks[1].get("output").is_none());
    assert_eq!(subtasks[2]["status"]["state"], "succeeded");
    assert_eq!(subtasks[3]["name"], "d");
    assert_eq!(subtasks[3]["status"]["state"], "skipped");
    assert!(payload.get("merged_output").is_none());
    assert!(!wire.contains(FAIL_MARKER), "{wire}");
    assert_secret_free(&wire);

    let mut steps = server.steps();
    steps.sort();
    assert_eq!(steps, ["a", "b", "c"], "d and the merge must not run");

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn planner_plan_runs_and_an_invalid_planner_plan_runs_no_subtask() -> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({"task": TASK_CANARY, "target": "default", "planner": "local/model-a"}),
    )
    .await?;
    assert_eq!(payload["status"], "completed", "{payload}");
    assert_eq!(payload["plan_source"], "planner");
    assert_eq!(payload["layers"], json!([["p1"], ["p2"]]));
    assert_eq!(payload["subtasks"][1]["output"], "result-p2");
    assert_secret_free(&wire);
    assert_eq!(server.steps(), ["plan", "p1", "p2"]);

    let (payload, wire) = call(
        &client,
        json!({"task": format!("{TASK_CANARY} {PLAN_CYCLE_MARKER}"), "target": "default"}),
    )
    .await?;
    assert_eq!(payload["status"], "error", "{payload}");
    assert_eq!(payload["error"]["code"], "internal", "{payload}");
    assert_eq!(
        payload["error"]["message"],
        "decomposition planner returned an invalid plan"
    );
    assert!(!wire.contains(PLAN_CYCLE_MARKER), "{wire}");
    assert_secret_free(&wire);
    assert_eq!(server.steps(), ["plan", "p1", "p2", "plan"]);

    client.cancel().await?;
    handle.await??;
    Ok(())
}

/// step-a -> step-b
fn two_layers() -> Value {
    json!({"subtasks": [subtask("b", &["a"]), subtask("a", &[])]})
}

/// Runs the two-layer plan and returns the step-b output.
async fn run_two_layers(dependency_context: Option<bool>) -> anyhow::Result<String> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let mut arguments = json!({"task": TASK_CANARY, "target": "default", "plan": two_layers()});
    if let Some(enabled) = dependency_context {
        arguments["dependency_context"] = json!(enabled);
    }
    let (payload, wire) = call(&client, arguments).await?;
    assert_eq!(payload["schema"], "vyane-decompose.v1", "{payload}");
    assert_eq!(payload["mode"], "run", "{payload}");
    assert_eq!(payload["status"], "completed", "{payload}");
    assert_eq!(payload["layers"], json!([["a"], ["b"]]));
    let subtasks = payload["subtasks"].as_array().unwrap();
    assert_eq!(subtasks[0]["name"], "a");
    assert_eq!(subtasks[0]["output"], "result-a");
    assert_eq!(subtasks[1]["name"], "b");
    assert_eq!(subtasks[1]["status"]["state"], "succeeded", "{payload}");
    assert!(payload.get("dependency_context").is_none(), "{payload}");
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert_eq!(server.steps(), ["a", "b"], "layers must stay ordered");
    let output = subtasks[1]["output"].as_str().unwrap().to_owned();
    client.cancel().await?;
    handle.await??;
    Ok(output)
}

#[tokio::test]
async fn omitted_dependency_context_passes_upstream_output_downstream() -> anyhow::Result<()> {
    assert_eq!(run_two_layers(None).await?, "result-b saw-a");
    Ok(())
}

#[tokio::test]
async fn dependency_context_true_passes_upstream_output_downstream() -> anyhow::Result<()> {
    assert_eq!(run_two_layers(Some(true)).await?, "result-b saw-a");
    Ok(())
}

#[tokio::test]
async fn dependency_context_false_keeps_downstream_prompt_independent() -> anyhow::Result<()> {
    assert_eq!(run_two_layers(Some(false)).await?, "result-b");
    Ok(())
}

#[tokio::test]
async fn dry_run_with_dependency_context_false_calls_no_model_and_opens_no_storage()
-> anyhow::Result<()> {
    let server = StepServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let data_dir = root.path().join("data");
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let before = storage_snapshot(&data_dir);
    let (payload, wire) = call(
        &client,
        json!({
            "task": TASK_CANARY,
            "plan": two_layers(),
            "dry_run": true,
            "dependency_context": false
        }),
    )
    .await?;
    assert_eq!(payload["schema"], "vyane-decompose.v1", "{payload}");
    assert_eq!(payload["mode"], "dry_run", "{payload}");
    assert_eq!(payload["status"], "valid", "{payload}");
    assert_eq!(payload["plan_source"], "provided");
    assert_eq!(payload["subtask_count"], 2);
    assert_eq!(payload["layer_count"], 2);
    assert_eq!(payload["layers"], json!([["a"], ["b"]]));
    assert!(payload.get("operation_status").is_none());
    assert!(payload.get("dependency_context").is_none(), "{payload}");
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(server.steps().is_empty(), "dry_run must not call a model");
    assert_eq!(
        storage_snapshot(&data_dir),
        before,
        "dry_run must not open storage"
    );
    client.cancel().await?;
    handle.await??;
    Ok(())
}

/// Every file under `dir` with its length and modified time.
fn storage_snapshot(
    dir: &std::path::Path,
) -> Vec<(std::path::PathBuf, u64, std::time::SystemTime)> {
    let mut entries = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        let Ok(read) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in read {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                pending.push(entry.path());
            }
            entries.push((entry.path(), meta.len(), meta.modified().unwrap()));
        }
    }
    entries.sort();
    entries
}
