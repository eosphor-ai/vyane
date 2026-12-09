//! Live `vyane_roundtable` coverage: schema, closed arguments, and the service runner.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rmcp::{ServiceExt as _, model::CallToolRequestParams, service::RunningService};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vyane_mcp::VyaneMcpServer;
use vyane_service::{StoragePaths, VyaneService};

const TOPIC_CANARY: &str = "CONVERGE_TOPIC_should_not_leak";
const DEADLOCK_CANARY: &str = "DEADLOCK_TOPIC_should_not_leak";
const PATH_CANARY: &str = "CANARY_WORKDIR_VALUE";
const SECRET_CANARY: &str = "sk-live-4f9a8b7c6d5e4f3a2b1c";
const SYSTEM_CANARY: &str = "CANARY_SYSTEM_PROMPT";
const MODE_CANARY: &str = "CANARY_MODE";

#[derive(Clone, Copy)]
enum Script {
    /// Round 1 concerns, later rounds support. The support reason is a secret
    /// the consensus machine must redact before it is stored.
    Converge,
    Deadlock,
    Support,
}

struct StanceServer {
    base_url: String,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for StanceServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StanceServer {
    async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let requests_task = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let requests = Arc::clone(&requests_task);
                tokio::spawn(async move {
                    let _ = answer(socket, script, requests).await;
                });
            }
        });
        Self {
            base_url: format!("http://{address}/v1"),
            requests,
            task,
        }
    }

    fn hits(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn reply(script: Script, body: &str) -> &'static str {
    match script {
        Script::Deadlock => "stance: concern\nreason: not yet",
        Script::Converge if body.contains("Round: 1") => "stance: concern\nreason: not yet",
        Script::Converge => "stance: support\nreason: sk-live-4f9a8b7c6d5e4f3a2b1c",
        Script::Support => "stance: support\nreason: ship it",
    }
}

async fn answer(
    mut socket: TcpStream,
    script: Script,
    requests: Arc<AtomicUsize>,
) -> std::io::Result<()> {
    let body = tokio::time::timeout(Duration::from_secs(5), read_body(&mut socket))
        .await
        .ok()
        .flatten();
    let Some(body) = body else {
        return Ok(());
    };
    requests.fetch_add(1, Ordering::SeqCst);
    let payload = json!({
        "id": "chatcmpl-roundtable",
        "model": "model-a",
        "choices": [{
            "message": { "role": "assistant", "content": reply(script, &body) },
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
    let (server_transport, client_transport) = tokio::io::duplex(256 * 1024);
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
            CallToolRequestParams::new("vyane_roundtable")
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
        TOPIC_CANARY,
        DEADLOCK_CANARY,
        PATH_CANARY,
        SECRET_CANARY,
        SYSTEM_CANARY,
        MODE_CANARY,
        "CANARY_WORKDIR",
    ] {
        assert!(!wire.contains(canary), "leaked {canary} in {wire}");
    }
}

fn targets() -> Vec<&'static str> {
    vec!["ada=local/model-a", "grace=local/model-a"]
}

#[tokio::test]
async fn tools_list_registers_roundtable_without_path_or_prompt_fields() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let service = service_for(root.path(), "https://example.invalid/v1");
    let (client, handle) = connect(service).await?;
    let tools = client.list_all_tools().await?;
    let tool = tools
        .iter()
        .find(|tool| tool.name == "vyane_roundtable")
        .expect("vyane_roundtable");
    let schema = serde_json::to_value(&tool.input_schema)?;
    assert_eq!(schema["additionalProperties"], false);
    let required = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(required, ["task", "targets"]);
    let properties = schema["properties"].as_object().unwrap();
    let mut names = properties.keys().cloned().collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        ["converge_threshold", "max_rounds", "targets", "task"]
    );
    for absent in ["workdir", "system", "mode", "sandbox", "ballot"] {
        assert!(properties.get(absent).is_none(), "{absent}");
    }
    assert_eq!(properties["targets"]["minItems"], 2);
    assert_eq!(properties["targets"]["maxItems"], 8);
    assert_eq!(properties["task"]["maxLength"], 8192);
    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn invalid_roundtable_arguments_are_closed_and_do_not_dispatch() -> anyhow::Result<()> {
    let server = StanceServer::start(Script::Support).await;
    let root = tempfile::tempdir()?;
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let root_canary = root.path().display().to_string();

    let cases = [
        json!({"task": "   ", "targets": targets()}),
        json!({"task": "", "targets": targets()}),
        json!({"task": "ship it", "targets": ["ada=local/model-a"]}),
        json!({"task": "ship it", "targets": ["", "grace=local/model-a"]}),
        json!({"task": "ship it", "targets": ["ada=../secret/model-a", "grace=local/model-a"]}),
        json!({"task": "ship it", "targets": ["ada=local/model-a", "ada=local/model-a"]}),
        json!({
            "task": "ship it",
            "targets": (0..9).map(|index| format!("p{index}=local/model-a")).collect::<Vec<_>>()
        }),
        json!({"task": "ship it", "targets": targets(), "max_rounds": 0}),
        json!({"task": "ship it", "targets": targets(), "max_rounds": 9}),
        json!({"task": "ship it", "targets": targets(), "converge_threshold": 0}),
        json!({"task": "ship it", "targets": targets(), "converge_threshold": 3}),
        json!({
            "task": format!("review {SECRET_CANARY} at C:\\{PATH_CANARY}\\notes"),
            "targets": targets()
        }),
        json!({
            "task": "ship it",
            "targets": targets(),
            "workdir": format!("C:\\{PATH_CANARY}"),
            "system": SYSTEM_CANARY,
            "mode": MODE_CANARY
        }),
    ];
    for arguments in cases {
        let (payload, wire) = call(&client, arguments).await?;
        assert_eq!(payload["status"], "error", "{payload}");
        assert_eq!(payload["error"]["code"], "invalid_argument", "{payload}");
        assert!(payload["error"]["message"].as_str().unwrap().len() < 200);
        assert_secret_free(&wire);
        assert!(!wire.contains(&root_canary), "{wire}");
    }
    assert_eq!(server.hits(), 0, "invalid input must not dispatch");

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn roundtable_converges_on_the_second_round_without_leaking_topic_or_secret()
-> anyhow::Result<()> {
    let server = StanceServer::start(Script::Converge).await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &server.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({
            "task": TOPIC_CANARY,
            "targets": ["ada=local/model-a@reviewer", "grace=local/model-a"],
            "max_rounds": 2,
            "converge_threshold": 2
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["consensus_state"], "consensus", "{payload}");
    assert_eq!(payload["rounds"], 2, "{payload}");
    assert_eq!(payload["detail_omitted"], false, "{payload}");
    assert_eq!(payload["transcript"].as_array().unwrap().len(), 2);
    assert_eq!(
        payload["transcript"][1]["turns"][0]["reason"], "[redacted]",
        "{payload}"
    );
    assert_eq!(payload["participants"].as_array().unwrap().len(), 2);
    assert!(payload.get("topic").is_none());
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary), "{wire}");
    assert!(!wire.contains(&server.base_url), "{wire}");
    assert_eq!(server.hits(), 4);

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn roundtable_deadlock_and_path_topic_stay_structured_and_redacted() -> anyhow::Result<()> {
    let deadlock = StanceServer::start(Script::Deadlock).await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &deadlock.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({
            "task": DEADLOCK_CANARY,
            "targets": targets(),
            "max_rounds": 1
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["consensus_state"], "deadlock", "{payload}");
    assert_eq!(payload["rounds"], 1, "{payload}");
    assert_eq!(payload["detail_omitted"], false);
    assert_eq!(payload["transcript"][0]["turns"][0]["stance"], "concern");
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary));
    assert_eq!(deadlock.hits(), 2);
    client.cancel().await?;
    handle.await??;

    let support = StanceServer::start(Script::Support).await;
    let root = tempfile::tempdir()?;
    let root_canary = root.path().display().to_string();
    let (client, handle) = connect(service_for(root.path(), &support.base_url)).await?;
    let (payload, wire) = call(
        &client,
        json!({
            "task": format!("inspect {PATH_CANARY} only"),
            "targets": targets()
        }),
    )
    .await?;
    assert_eq!(payload["operation_status"], "completed", "{payload}");
    assert_eq!(payload["consensus_state"], "consensus", "{payload}");
    assert_eq!(payload["rounds"], 1, "{payload}");
    assert_eq!(payload["transcript"][0]["turns"][0]["reason"], "ship it");
    assert_secret_free(&wire);
    assert!(!wire.contains(&root_canary));
    assert!(!wire.contains(&support.base_url));
    assert_eq!(support.hits(), 2);
    client.cancel().await?;
    handle.await??;
    Ok(())
}

/// A participant on a provider with no HTTP endpoint would run through a CLI
/// harness. Roundtable refuses it before any turn instead.
#[tokio::test]
async fn harness_backed_participant_is_refused_before_any_turn() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let server = StanceServer::start(Script::Support).await;
    let config = root.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            r#"
            [providers.local]
            base_url = "{}"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "model-a"

            [providers.cli]
            base_url = ""
            auth_style = "x_api_key"
            protocol = "anthropic_messages"
            default_model = ""

            [profiles.default]
            provider = "local"
            model = "model-a"

            [profiles.cli]
            provider = "cli"
            protocol = "anthropic_messages"
            harness = "claude-code"
            model = ""
            "#,
            server.base_url
        ),
    )?;
    let loaded = vyane_service::load_config(Some(&config))?;
    let service = VyaneService::from_loaded_with_paths(
        loaded,
        StoragePaths::from_data_dir(root.path().join("data")),
    )?;
    let (client, handle) = connect(service).await?;

    let (payload, _) = call(
        &client,
        json!({ "task": "ship it", "targets": ["ada=local/model-a", "grace=cli/sonnet"] }),
    )
    .await?;
    assert_eq!(payload["status"], "error", "{payload}");
    assert_eq!(payload["error"]["code"], "invalid_argument", "{payload}");
    assert_eq!(
        payload["error"]["message"],
        vyane_service::ROUNDTABLE_HARNESS_PARTICIPANT
    );
    assert_eq!(server.hits(), 0, "a refused roundtable must not dispatch");
    assert!(!root.path().join("data").join("ledger.jsonl").exists());

    client.cancel().await?;
    handle.await??;
    Ok(())
}
