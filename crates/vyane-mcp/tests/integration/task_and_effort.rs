//! Opt-in background-task tools and the `effort` argument on dispatch and
//! broadcast.

#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use rmcp::{
    ServiceExt as _,
    model::{CallToolRequestParams, CallToolResult},
};
use vyane_mcp::{
    TaskCancelView, TaskControl, TaskControlError, TaskControlFuture, TaskListPage, TaskView,
    VyaneMcpServer, WorkflowControl, WorkflowControlError, WorkflowControlFuture,
    WorkflowSubmitRequest, WorkflowView,
};
use vyane_service::{StoragePaths, VyaneService};
use vyane_task::{FailureCode, TaskState};
use vyane_workflow::WorkflowRunId;

const OWN_TASK: &str = "0190f5a2-7c1e-7a3b-9c4d-5e6f7a8b9c0d";
const FOREIGN_TASK: &str = "0190f5a2-7c1e-7a3b-9c4d-000000000000";
const CANARY: &str = "DO_NOT_REFLECT_THIS_VALUE";
const TASK_TOOLS: [&str; 3] = ["vyane_task_list", "vyane_task_status", "vyane_task_cancel"];

/// Owns exactly one task; every other id is not found, as the real port must
/// report another owner's task.
#[derive(Default)]
struct FakeTaskControl {
    statuses: Mutex<Vec<String>>,
    cancellations: Mutex<Vec<String>>,
    list_error: Mutex<Option<TaskControlError>>,
    list_limits: Mutex<Vec<usize>>,
}

fn view(state: TaskState) -> TaskView {
    let at = chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
        .unwrap()
        .to_utc();
    TaskView {
        id: OWN_TASK.into(),
        task_digest: "digest".into(),
        target: "review".into(),
        state,
        created_at: at,
        started_at: Some(at),
        updated_at: at,
        finished_at: state.is_terminal().then_some(at),
        revision: 3,
        ledger_run_id: None,
        failure_code: (state == TaskState::Cancelled).then_some(FailureCode::Cancelled),
        persistence: None,
    }
}

impl TaskControl for FakeTaskControl {
    fn list(&self, limit: usize) -> TaskControlFuture<'_, Result<TaskListPage, TaskControlError>> {
        Box::pin(async move {
            self.list_limits.lock().unwrap().push(limit);
            if let Some(error) = self.list_error.lock().unwrap().take() {
                return Err(error);
            }
            Ok(TaskListPage {
                items: vec![view(TaskState::Running)],
                truncated: limit == 1,
            })
        })
    }

    fn status(&self, id: String) -> TaskControlFuture<'_, Result<TaskView, TaskControlError>> {
        Box::pin(async move {
            self.statuses.lock().unwrap().push(id.clone());
            if id == OWN_TASK {
                Ok(view(TaskState::Running))
            } else {
                Err(TaskControlError::NotFound)
            }
        })
    }

    fn cancel(
        &self,
        id: String,
    ) -> TaskControlFuture<'_, Result<TaskCancelView, TaskControlError>> {
        Box::pin(async move {
            self.cancellations.lock().unwrap().push(id.clone());
            if id == OWN_TASK {
                Ok(TaskCancelView {
                    confirmed: true,
                    task: view(TaskState::Cancelled),
                })
            } else {
                Err(TaskControlError::NotFound)
            }
        })
    }
}

struct NoWorkflow;

impl WorkflowControl for NoWorkflow {
    fn submit(
        &self,
        _: WorkflowSubmitRequest,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>> {
        Box::pin(async { Err(WorkflowControlError::Unavailable) })
    }

    fn status(
        &self,
        _: WorkflowRunId,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>> {
        Box::pin(async { Err(WorkflowControlError::Unavailable) })
    }

    fn cancel(
        &self,
        _: WorkflowRunId,
    ) -> WorkflowControlFuture<'_, Result<WorkflowView, WorkflowControlError>> {
        Box::pin(async { Err(WorkflowControlError::Unavailable) })
    }
}

type Client = rmcp::service::RunningService<rmcp::RoleClient, ()>;

async fn connect(
    server: VyaneMcpServer,
) -> anyhow::Result<(Client, tokio::task::JoinHandle<anyhow::Result<()>>)> {
    let (server_transport, client_transport) = tokio::io::duplex(512 * 1024);
    let handle = tokio::spawn(async move {
        server.serve(server_transport).await?.waiting().await?;
        anyhow::Ok(())
    });
    let client = <() as rmcp::ServiceExt<rmcp::RoleClient>>::serve((), client_transport).await?;
    Ok((client, handle))
}

async fn tool_names(server: VyaneMcpServer) -> anyhow::Result<Vec<String>> {
    let (client, handle) = connect(server).await?;
    let names = client
        .list_all_tools()
        .await?
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    client.cancel().await?;
    handle.await??;
    Ok(names)
}

async fn call(client: &Client, name: &str, arguments: serde_json::Value) -> serde_json::Value {
    let result = client
        .call_tool(
            CallToolRequestParams::new(name.to_owned())
                .with_arguments(arguments.as_object().unwrap().clone()),
        )
        .await
        .unwrap();
    result_payload(result)
}

fn result_payload(result: CallToolResult) -> serde_json::Value {
    let wire = serde_json::to_value(result).unwrap();
    serde_json::from_str(wire["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn test_service() -> anyhow::Result<(VyaneService, tempfile::TempDir)> {
    let root = tempfile::Builder::new()
        .prefix("vyane-mcp-task-effort-")
        .tempdir()?;
    let config = root.path().join("config.toml");
    std::fs::write(
        &config,
        r#"
        [providers.safe]
        base_url = "https://example.invalid/v1"
        api_key_env = "VYANE_TEST_UNUSED_KEY"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "safe"

        [profiles.default]
        provider = "safe"
        model = "safe"

        [providers.cli]
        base_url = "https://example.invalid/v1"
        auth_style = "bearer"
        protocol = "openai_chat"
        default_model = "cli"

        [profiles.codex]
        provider = "cli"
        protocol = "openai_chat"
        harness = "codex-cli"
        model = "codex-model"

        [profiles.cursor]
        provider = "cli"
        protocol = "openai_chat"
        harness = "cursor-cli"
        model = "cursor-model"
        "#,
    )?;
    let loaded = vyane_service::load_config(Some(&config))?;
    let service = VyaneService::from_loaded_with_paths(
        loaded,
        StoragePaths::from_data_dir(root.path().join("data")),
    )?;
    Ok((service, root))
}

#[tokio::test]
async fn task_tools_are_opt_in_and_leave_the_default_sets_unchanged() -> anyhow::Result<()> {
    let (service, _root) = test_service()?;

    let base = tool_names(VyaneMcpServer::new(service.clone())).await?;
    assert_eq!(base.len(), 13);
    let workflow = tool_names(VyaneMcpServer::with_workflow_control(
        service.clone(),
        Arc::new(NoWorkflow),
    ))
    .await?;
    assert_eq!(workflow.len(), 16);
    for names in [&base, &workflow] {
        assert!(
            TASK_TOOLS
                .iter()
                .all(|tool| !names.iter().any(|n| n == tool))
        );
    }

    let tasks_only = tool_names(
        VyaneMcpServer::new(service.clone())
            .with_task_control(Arc::new(FakeTaskControl::default())),
    )
    .await?;
    assert_eq!(tasks_only.len(), 16);
    assert!(
        !tasks_only
            .iter()
            .any(|name| name == "vyane_workflow_submit")
    );

    let both = tool_names(
        VyaneMcpServer::with_workflow_control(service, Arc::new(NoWorkflow))
            .with_task_control(Arc::new(FakeTaskControl::default())),
    )
    .await?;
    assert_eq!(both.len(), 19);
    assert!(TASK_TOOLS.iter().all(|tool| both.iter().any(|n| n == tool)));
    Ok(())
}

#[tokio::test]
async fn task_tools_are_owner_scoped_strict_and_never_echo_input() -> anyhow::Result<()> {
    let (service, _root) = test_service()?;
    let fake = Arc::new(FakeTaskControl::default());
    let (client, handle) =
        connect(VyaneMcpServer::new(service).with_task_control(fake.clone())).await?;

    let listed = call(&client, "vyane_task_list", serde_json::json!({})).await;
    assert_eq!(listed["truncated"], false);
    assert_eq!(listed["items"][0]["id"], OWN_TASK);
    assert_eq!(listed["items"][0]["state"], "running");
    let fields = listed["items"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    for field in &fields {
        assert!(
            [
                "id",
                "task_digest",
                "target",
                "state",
                "created_at",
                "started_at",
                "updated_at",
                "finished_at",
                "revision",
                "ledger_run_id",
                "failure_code",
                "persistence",
            ]
            .contains(&field.as_str()),
            "unexpected task field {field}"
        );
    }

    let status = call(
        &client,
        "vyane_task_status",
        serde_json::json!({ "id": OWN_TASK }),
    )
    .await;
    assert_eq!(status["task"]["id"], OWN_TASK);
    assert_eq!(status["task"]["state"], "running");

    for tool in ["vyane_task_status", "vyane_task_cancel"] {
        let foreign = call(&client, tool, serde_json::json!({ "id": FOREIGN_TASK })).await;
        assert_eq!(foreign["status"], "error", "{tool}");
        assert_eq!(foreign["error"]["code"], "not_found", "{tool}");
        assert_eq!(foreign["error"]["message"], "task was not found", "{tool}");
        assert!(!foreign.to_string().contains(FOREIGN_TASK), "{tool}");
    }

    let cancelled = call(
        &client,
        "vyane_task_cancel",
        serde_json::json!({ "id": OWN_TASK }),
    )
    .await;
    assert_eq!(cancelled["confirmed"], true);
    assert_eq!(cancelled["task"]["state"], "cancelled");
    assert_eq!(cancelled["task"]["failure_code"], "cancelled");

    // Non-canonical ids and unknown fields are refused before the port runs.
    let statuses_before = fake.statuses.lock().unwrap().len();
    let cancels_before = fake.cancellations.lock().unwrap().len();
    for tool in ["vyane_task_status", "vyane_task_cancel"] {
        for arguments in [
            serde_json::json!({ "id": CANARY }),
            serde_json::json!({ "id": OWN_TASK.to_uppercase() }),
            serde_json::json!({ "id": OWN_TASK, "owner": CANARY }),
            serde_json::json!({}),
        ] {
            let invalid = call(&client, tool, arguments).await;
            assert_eq!(invalid["error"]["code"], "invalid_argument", "{tool}");
            assert!(!invalid.to_string().contains(CANARY), "{tool}");
        }
    }
    let one = call(
        &client,
        "vyane_task_list",
        serde_json::json!({ "limit": 1 }),
    )
    .await;
    assert_eq!(one["truncated"], true);
    let most = call(
        &client,
        "vyane_task_list",
        serde_json::json!({ "limit": 200 }),
    )
    .await;
    assert_eq!(most["truncated"], false);
    assert_eq!(*fake.list_limits.lock().unwrap(), [50, 1, 200]);
    for arguments in [
        serde_json::json!({ "owner": CANARY }),
        serde_json::json!({ "limit": 0 }),
        serde_json::json!({ "limit": 201 }),
        serde_json::json!({ "limit": -1 }),
        serde_json::json!({ "limit": CANARY }),
    ] {
        let invalid_list = call(&client, "vyane_task_list", arguments).await;
        assert_eq!(invalid_list["error"]["code"], "invalid_argument");
        assert!(!invalid_list.to_string().contains(CANARY));
    }
    assert_eq!(fake.list_limits.lock().unwrap().len(), 3);
    assert_eq!(fake.statuses.lock().unwrap().len(), statuses_before);
    assert_eq!(fake.cancellations.lock().unwrap().len(), cancels_before);

    for (error, code) in [
        (TaskControlError::NotFound, "not_found"),
        (TaskControlError::Unavailable, "unavailable"),
        (TaskControlError::CancelTimedOut, "unavailable"),
        (TaskControlError::Internal, "internal"),
    ] {
        *fake.list_error.lock().unwrap() = Some(error);
        let failed = call(&client, "vyane_task_list", serde_json::json!({})).await;
        assert_eq!(failed["error"]["code"], code);
        assert_eq!(failed["error"].as_object().unwrap().len(), 2);
    }

    client.cancel().await?;
    handle.await??;
    Ok(())
}

#[tokio::test]
async fn dispatch_and_broadcast_advertise_and_validate_effort() -> anyhow::Result<()> {
    let (service, _root) = test_service()?;
    let (client, handle) = connect(VyaneMcpServer::new(service)).await?;

    let tools = client.list_all_tools().await?;
    for name in ["vyane_dispatch", "vyane_broadcast"] {
        let tool = tools.iter().find(|tool| tool.name == name).unwrap();
        let schema = serde_json::to_value(&tool.input_schema)?;
        let effort = &schema["properties"]["effort"];
        assert!(effort.is_object(), "{name} schema lacks effort: {schema}");
        assert!(
            effort["description"]
                .as_str()
                .is_some_and(|text| text.contains("xhigh") && text.contains("max")),
            "{name}: {effort}"
        );
        let reference = effort["anyOf"]
            .as_array()
            .and_then(|options| options.iter().find_map(|option| option["$ref"].as_str()))
            .unwrap_or_else(|| panic!("{name}: effort is not an enum reference: {effort}"));
        let definition = reference.strip_prefix("#/$defs/").unwrap();
        assert_eq!(
            schema["$defs"][definition]["enum"],
            serde_json::json!(["low", "medium", "high", "xhigh", "max"]),
            "{name}"
        );
        let required = schema["required"].as_array().cloned().unwrap_or_default();
        assert!(!required.iter().any(|field| field == "effort"), "{name}");
    }

    let base_dispatch = serde_json::json!({ "task": "hello", "target": "default" });
    let base_broadcast = serde_json::json!({ "task": "hello", "targets": "default" });
    for (tool, base) in [
        ("vyane_dispatch", &base_dispatch),
        ("vyane_broadcast", &base_broadcast),
    ] {
        for invalid in [CANARY, "MAX", "", "turbo"] {
            let mut arguments = base.clone();
            arguments["effort"] = invalid.into();
            let refused = call(&client, tool, arguments).await;
            assert_eq!(refused["error"]["code"], "invalid_argument", "{tool}");
            assert_eq!(
                refused["error"]["message"], "effort must be one of low, medium, high, xhigh, max",
                "{tool}"
            );
            assert!(!refused.to_string().contains(CANARY), "{tool}");
        }
        let mut wrong_type = base.clone();
        wrong_type["effort"] = 3.into();
        let refused = call(&client, tool, wrong_type).await;
        assert_eq!(refused["error"]["code"], "invalid_argument", "{tool}");
    }

    // One named harness target that cannot map the level is refused before
    // anything runs, with a static message.
    for (target, effort) in [("codex", "max"), ("cursor", "high")] {
        let refused = call(
            &client,
            "vyane_dispatch",
            serde_json::json!({ "task": "hello", "target": target, "effort": effort }),
        )
        .await;
        assert_eq!(refused["error"]["code"], "invalid_argument", "{target}");
        assert_eq!(
            refused["error"]["message"], "effort level is not supported by the target harness",
            "{target}"
        );
    }

    client.cancel().await?;
    handle.await??;
    Ok(())
}
