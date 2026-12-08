//! Live `vyane_collaborate` coverage: schema, strict argument checks that
//! run before any storage write or model call, the dry-run preview, round
//! context, an immediate stop, and redaction.

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::{ServiceExt as _, model::CallToolRequestParams, service::RunningService};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vyane_mcp::{CollaborateArgs, VyaneMcpServer};
use vyane_service::{StoragePaths, VyaneService};

const TASK_CANARY: &str = "COLLABORATE_TASK_should_not_leak";
const SECRET_CANARY: &str = "sk-live-5f4e3d2c1b0a9f8e7d6c";
const PATH_CANARY: &str = "CANARY_WORKDIR_VALUE";
const SYSTEM_CANARY: &str = "CANARY_SYSTEM_PROMPT";
const OWNER_CANARY: &str = "CANARY_OWNER_VALUE";
const STOP_MARKER: &str = "PLEASE_STOP_NOW";
const ROUND_ONE_MARKER: &str = "ROUND_ONE_OPINION";

/// Chat stub. Replies depend on the call order and the request body and
/// never echo the request.
struct TurnServer {
    base_url: String,
    bodies: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TurnServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TurnServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let bodies_task = Arc::clone(&bodies);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let bodies = Arc::clone(&bodies_task);
                tokio::spawn(async move {
                    let _ = answer(socket, bodies).await;
                });
            }
        });
        Self {
            base_url: format!("http://{address}/v1"),
            bodies,
            task,
        }
    }

    fn calls(&self) -> usize {
        self.bodies.lock().unwrap().len()
    }

    fn bodies(&self) -> Vec<String> {
        self.bodies.lock().unwrap().clone()
    }
}

/// Reply for call number `index` (zero-based). With two participants the
/// first two calls are round one.
fn reply(index: usize, body: &str) -> String {
    if body.contains(STOP_MARKER) {
        return "halting here\nVERDICT: stopped".to_owned();
    }
    if index < 2 {
        return format!("{ROUND_ONE_MARKER} {index}\nVERDICT: continue");
    }
    if body.contains(ROUND_ONE_MARKER) {
        "saw round one\nVERDICT: consensus".to_owned()
    } else {
        "fresh view\nVERDICT: consensus".to_owned()
    }
}

async fn answer(mut socket: TcpStream, bodies: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
    let body = tokio::time::timeout(Duration::from_secs(5), read_body(&mut socket))
        .await
        .ok()
        .flatten();
    let Some(body) = body else {
        return Ok(());
    };
    let content = {
        let mut bodies = bodies.lock().unwrap();
        let content = reply(bodies.len(), &body);
        bodies.push(body);
        content
    };
    let payload = json!({
        "id": "chatcmpl-collaborate",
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
            CallToolRequestParams::new("vyane_collaborate")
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
        SECRET_CANARY,
        PATH_CANARY,
        SYSTEM_CANARY,
        OWNER_CANARY,
        "Collaboration pattern",
        "VERDICT instructions",
    ] {
        assert!(!wire.contains(canary), "leaked {canary} in {wire}");
    }
}

fn task() -> String {
    format!("{TASK_CANARY} {SECRET_CANARY}")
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

#[tokio::test]
async fn tools_list_registers_collaborate_without_path_or_prompt_fields() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let service = service_for(root.path(), "https://example.invalid/v1");
    let (client, handle) = connect(service).await?;
    let tools = client.list_all_tools().await?;
    assert_eq!(tools.len(), 13);
    let tool = tools
        .iter()
        .find(|tool| tool.name == "vyane_collaborate")
        .expect("vyane_collaborate");
    assert!(tool.description.as_deref().unwrap().contains("read-only"));
    let schema = serde_json::to_value(&tool.input_schema)?;
    assert_eq!(schema["additionalProperties"], false);
    let mut required = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    required.sort();
    assert_eq!(required, ["participants", "task"]);
    let properties = schema["properties"].as_object().unwrap();
    let mut names = properties.keys().cloned().collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        [
            "dry_run",
            "max_rounds",
            "participants",
            "pattern",
            "round_context",
            "task"
        ]
    );
    for absent in [
        "workdir",
        "system",
        "sandbox",
        "session",
        "owner",
        "timeout_secs",
    ] {
        assert!(properties.get(absent).is_none(), "{absent}");
    }
    assert_eq!(properties["max_rounds"]["minimum"], 1);
    assert_eq!(properties["max_rounds"]["maximum"], 16);
    assert_eq!(properties["participants"]["minItems"], 1);
    assert_eq!(properties["participants"]["maxItems"], 16);
    assert_eq!(properties["task"]["maxLength"], 65536);
    for flag in ["round_context", "dry_run"] {
        let text = properties[flag].to_string();
        assert!(text.contains("boolean"), "{flag}: {text}");
    }
    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn invalid_arguments_fail_closed_before_storage_or_any_model_call() -> anyhow::Result<()> {
    let server = TurnServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let data_dir = root.path().join("data");
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let before = storage_snapshot(&data_dir);

    let two = json!(["local/model-a", "local/model-b"]);
    let cases = [
        (
            json!({"task": task(), "participants": two, "workdir": format!("C:\\{PATH_CANARY}")}),
            "schema",
        ),
        (
            json!({"task": task(), "participants": two, "system": SYSTEM_CANARY}),
            "schema",
        ),
        (
            json!({"task": task(), "participants": two, "owner": OWNER_CANARY}),
            "schema",
        ),
        (
            json!({"task": task(), "participants": two, "sandbox": "full"}),
            "schema",
        ),
        (
            json!({"task": task(), "participants": two, "round_context": "no"}),
            "schema",
        ),
        (json!({"participants": two}), "schema"),
        (json!({"task": task()}), "schema"),
        (
            json!({"task": task(), "participants": two, "pattern": SECRET_CANARY}),
            "pattern must be",
        ),
        (
            json!({"task": task(), "participants": two, "pattern": "Review"}),
            "pattern must be",
        ),
        (json!({"task": "   ", "participants": two}), "task is empty"),
        (
            json!({"task": "x".repeat(64 * 1024 + 1), "participants": two}),
            "task is too long",
        ),
        (
            json!({"task": task(), "participants": two, "max_rounds": 0}),
            "max_rounds",
        ),
        (
            json!({"task": task(), "participants": two, "max_rounds": 17}),
            "max_rounds",
        ),
        (
            json!({"task": task(), "participants": ["local/model-a"], "pattern": "consensus"}),
            "too_few_participants",
        ),
        (
            json!({"task": task(), "participants": ["local/model-a"], "pattern": "debate"}),
            "too_few_participants",
        ),
        (
            json!({"task": task(), "participants": [], "pattern": "review"}),
            "too_few_participants",
        ),
        (
            json!({
                "task": task(),
                "participants": ["local/model-a", "local/model-a"],
                "pattern": "consensus"
            }),
            "duplicate_participant",
        ),
        (
            json!({
                "task": task(),
                "participants": (0..17).map(|index| format!("local/m{index}")).collect::<Vec<_>>()
            }),
            "too_many_participants",
        ),
        (
            json!({"task": task(), "participants": ["default"]}),
            "provider/model",
        ),
        (
            json!({"task": task(), "participants": ["auto"]}),
            "provider/model",
        ),
        (
            json!({"task": task(), "participants": ["profile:default/x"]}),
            "provider/model",
        ),
        (
            json!({"task": task(), "participants": [format!("local/{SECRET_CANARY} x")]}),
            "provider/model",
        ),
        (
            json!({"task": task(), "participants": ["local\\..\\x/model-a"]}),
            "provider/model",
        ),
        (
            json!({"task": task(), "participants": [format!("{SECRET_CANARY}/model-a")]}),
            "not configured",
        ),
    ];
    for (arguments, expected) in cases {
        let (payload, wire) = call(&client, arguments).await?;
        assert_eq!(payload["status"], "error", "{payload}");
        let message = payload["error"]["message"].as_str().unwrap();
        assert!(message.contains(expected), "{expected}: {payload}");
        assert!(message.len() < 200);
        assert_secret_free(&wire);
        assert!(!wire.contains(&root_canary), "{wire}");
        assert!(!wire.contains(&server.base_url), "{wire}");
    }
    assert_eq!(server.calls(), 0, "invalid input must not call a model");
    assert_eq!(
        storage_snapshot(&data_dir),
        before,
        "invalid input must not write storage"
    );

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn dry_run_previews_without_any_model_call_or_storage_write() -> anyhow::Result<()> {
    let server = TurnServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let data_dir = root.path().join("data");
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let before = storage_snapshot(&data_dir);
    let (payload, wire) = call(
        &client,
        json!({
            "task": task(),
            "pattern": "debate",
            "participants": ["local/model-a", "local/model-b"],
            "max_rounds": 3,
            "round_context": false,
            "dry_run": true
        }),
    )
    .await?;
    assert_eq!(payload["schema"], "vyane-collaborate.v1", "{payload}");
    assert_eq!(payload["mode"], "dry_run", "{payload}");
    assert_eq!(payload["status"], "valid", "{payload}");
    assert_eq!(payload["pattern"], "debate");
    assert_eq!(payload["max_rounds"], 3);
    assert_eq!(payload["round_context"], false);
    assert_eq!(payload["sandbox"], "read_only");
    assert_eq!(
        payload["participants"],
        json!([
            {"provider": "local", "model": "model-a", "protocol": "openai_chat"},
            {"provider": "local", "model": "model-b", "protocol": "openai_chat"}
        ])
    );
    assert!(payload.get("operation_status").is_none());
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(!wire.contains(&server.base_url), "{wire}");
    assert_eq!(server.calls(), 0, "dry_run must not call a model");
    assert_eq!(
        storage_snapshot(&data_dir),
        before,
        "dry_run must not write storage"
    );

    let (payload, _) = call(
        &client,
        json!({"task": task(), "participants": ["local/model-a"], "dry_run": true}),
    )
    .await?;
    assert_eq!(payload["pattern"], "review", "{payload}");
    assert_eq!(payload["max_rounds"], 4);
    assert_eq!(payload["round_context"], true);
    assert_eq!(server.calls(), 0);

    client.cancel().await?;
    handle.await??;
    Ok(())
}

/// Runs a two-participant consensus and returns the payload and the bodies
/// the stub received.
async fn run_consensus(round_context: Option<bool>) -> anyhow::Result<(Value, Vec<String>)> {
    let server = TurnServer::start().await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let mut arguments = json!({
        "task": task(),
        "pattern": "consensus",
        "participants": ["local/model-a", "local/model-b"],
        "max_rounds": 3
    });
    if let Some(enabled) = round_context {
        arguments["round_context"] = json!(enabled);
    }
    let (payload, wire) = call(&client, arguments).await?;
    assert_eq!(payload["schema"], "vyane-collaborate.v1", "{payload}");
    assert_eq!(payload["mode"], "run", "{payload}");
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["status"], "converged", "{payload}");
    assert_eq!(payload["pattern"], "consensus");
    assert_eq!(payload["sandbox"], "read_only");
    assert_eq!(payload["rounds_completed"], 2);
    assert_eq!(payload["detail_omitted"], false);
    assert_eq!(payload["round_context"], round_context.unwrap_or(true));
    let turns = payload["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 4, "{payload}");
    assert_eq!(turns[0]["round"], 1);
    assert_eq!(turns[0]["participant"], "local/model-a");
    assert_eq!(turns[0]["outcome"], "continue");
    assert_eq!(turns[1]["participant"], "local/model-b");
    assert_eq!(turns[3]["round"], 2);
    assert_eq!(turns[3]["outcome"], "consensus");
    for turn in turns {
        assert!(turn.get("task").is_none());
        assert!(turn.get("prompt").is_none());
    }
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(!wire.contains(&server.base_url), "{wire}");
    let bodies = server.bodies();
    assert_eq!(bodies.len(), 4);
    // The task reached every participant even though it is never returned.
    assert!(bodies.iter().all(|body| body.contains(TASK_CANARY)));
    client.cancel().await?;
    handle.await??;
    Ok((payload, bodies))
}

#[tokio::test]
async fn omitted_round_context_passes_round_one_replies_into_round_two() -> anyhow::Result<()> {
    let (payload, bodies) = run_consensus(None).await?;
    assert!(bodies[2].contains(ROUND_ONE_MARKER));
    assert!(
        payload["turns"][2]["response"]
            .as_str()
            .unwrap()
            .starts_with("saw round one"),
        "{payload}"
    );
    Ok(())
}

#[tokio::test]
async fn round_context_false_keeps_round_two_independent() -> anyhow::Result<()> {
    let (payload, bodies) = run_consensus(Some(false)).await?;
    assert!(!bodies[2].contains(ROUND_ONE_MARKER));
    assert!(!bodies[3].contains(ROUND_ONE_MARKER));
    assert!(
        payload["turns"][2]["response"]
            .as_str()
            .unwrap()
            .starts_with("fresh view"),
        "{payload}"
    );
    Ok(())
}

#[tokio::test]
async fn stopped_verdict_halts_before_the_next_participant() -> anyhow::Result<()> {
    let server = TurnServer::start().await;
    let root = tempfile::tempdir()?;
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({
            "task": format!("{} {STOP_MARKER}", task()),
            "pattern": "debate",
            "participants": ["local/model-a", "local/model-b"]
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["status"], "stopped", "{payload}");
    assert_eq!(payload["rounds_completed"], 1);
    let turns = payload["turns"].as_array().unwrap();
    assert_eq!(turns.len(), 1, "{payload}");
    assert_eq!(turns[0]["outcome"], "stopped");
    assert!(!wire.contains(STOP_MARKER), "{wire}");
    assert_secret_free(&wire);
    assert_eq!(server.calls(), 1, "a stop must halt before the next turn");
    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[test]
fn collaborate_args_debug_never_prints_the_task_or_participants() {
    let args: CollaborateArgs = serde_json::from_value(json!({
        "task": task(),
        "pattern": "consensus",
        "participants": [format!("local/{SECRET_CANARY}"), "local/model-b"],
        "max_rounds": 2,
        "round_context": false,
        "dry_run": true
    }))
    .unwrap();
    let debug = format!("{args:?}");
    assert!(!debug.contains(TASK_CANARY), "{debug}");
    assert!(!debug.contains(SECRET_CANARY), "{debug}");
    assert!(debug.contains("task_bytes"), "{debug}");
    assert!(debug.contains("participants: 2"), "{debug}");
}
