//! Explicit per-request effort on service dispatch, broadcast, and `auto`.
//!
//! A request level overrides the profile default on every leg. A chain of one
//! named CLI harness target that cannot map the level is refused before any
//! executor is built; failover chains, `auto` routes, and broadcast targets
//! are passed through to kernel effort admission.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use vyane_core::{
    BoundTarget, CancellationToken, ChatClient, ChatOutcome, ChatRequest, Effort, ErrorKind,
    HarnessKind, Ledger, Protocol, Sandbox, SessionStore, TaskSpec, VyaneError,
};
use vyane_kernel::{CapabilityManifest, Dispatcher, Executor, ExecutorFactory};
use vyane_ledger::{FsSessionStore, JsonlLedger};
use vyane_service::{
    BroadcastParams, DispatchParams, LoadedConfig, Runtime, StoragePaths, UnsupportedRequestEffort,
    VyaneService, apply_request_effort, load_config, plan_dispatch_with, plan_dispatch_with_effort,
};

const CONFIG: &str = r#"
[providers.fixture]
base_url = "http://127.0.0.1:9"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "fixture-model"

[profiles.chat]
provider = "fixture"
protocol = "openai_chat"
harness = "none"
model = "chat-model"
tier = "economy"

[profiles.chat.params]
effort = "low"

[profiles.chat-b]
provider = "fixture"
protocol = "openai_chat"
harness = "none"
model = "chat-b-model"
tier = "economy"

[profiles.codex]
provider = "fixture"
protocol = "openai_chat"
harness = "codex-cli"
model = "codex-model"

[profiles.cursor]
provider = "fixture"
protocol = "openai_chat"
harness = "cursor-cli"
model = "cursor-model"

[profiles.codex-then-chat]
provider = "fixture"
protocol = "openai_chat"
harness = "codex-cli"
model = "codex-model"
failover = ["chat"]

[profiles.cursor-then-chat]
provider = "fixture"
protocol = "openai_chat"
harness = "cursor-cli"
model = "cursor-model"
failover = ["chat"]
"#;

/// `(model, effort)` for every executor the dispatcher built.
type Built = Arc<Mutex<Vec<(String, Option<Effort>)>>>;

struct OkChat;

#[async_trait::async_trait]
impl ChatClient for OkChat {
    fn protocol(&self) -> Protocol {
        Protocol::OpenaiChat
    }

    async fn complete(&self, _: ChatRequest) -> Result<ChatOutcome, VyaneError> {
        Ok(ChatOutcome {
            text: "ok".into(),
            ..ChatOutcome::default()
        })
    }
}

/// Builds a chat executor for every target, CLI harness legs included, and
/// records the effort each one would have run with.
struct RecordingFactory {
    built: Built,
}

impl ExecutorFactory for RecordingFactory {
    fn capability_manifest(&self, _: &BoundTarget) -> CapabilityManifest {
        CapabilityManifest::chat_only()
    }

    fn make(&self, bound: &BoundTarget) -> Result<Executor, VyaneError> {
        self.built
            .lock()
            .unwrap()
            .push((bound.target.model.as_str().to_owned(), bound.params.effort));
        Ok(Executor::Chat(Arc::new(OkChat)))
    }
}

fn loaded(dir: &Path) -> LoadedConfig {
    let path = dir.join("config.toml");
    fs::write(&path, CONFIG).unwrap();
    load_config(Some(&path)).unwrap()
}

fn recording_service(dir: &Path) -> (VyaneService, Built) {
    let paths = StoragePaths::from_data_dir(dir.join("data"));
    let ledger: Arc<dyn Ledger> = Arc::new(JsonlLedger::new(&paths.ledger_path));
    let sessions: Arc<dyn SessionStore> = Arc::new(FsSessionStore::new(&paths.sessions_dir));
    let base = VyaneService::from_loaded_with_paths(loaded(dir), paths).unwrap();
    let built = Built::default();
    let dispatcher = Dispatcher::new(
        Arc::new(RecordingFactory {
            built: Arc::clone(&built),
        }),
        Arc::clone(&ledger),
        Arc::clone(&sessions),
    );
    let service = base.with_runtime(Runtime {
        dispatcher,
        ledger,
        sessions,
    });
    (service, built)
}

fn dispatch(target: &str, effort: Option<Effort>, labels: &[&str]) -> DispatchParams {
    DispatchParams {
        task: "reply with ok".into(),
        target: target.into(),
        harness: None,
        model: None,
        workdir: None,
        sandbox: Some(Sandbox::ReadOnly),
        session: None,
        system: None,
        timeout_secs: None,
        labels: labels.iter().map(|label| (*label).to_owned()).collect(),
        effort,
    }
}

fn built(built: &Built) -> Vec<(String, Option<Effort>)> {
    built.lock().unwrap().clone()
}

#[tokio::test]
async fn request_effort_overrides_the_profile_default() {
    let dir = tempfile::tempdir().unwrap();
    let (service, recorded) = recording_service(dir.path());

    service
        .dispatch(dispatch("chat", None, &[]), CancellationToken::new())
        .await
        .unwrap();
    service
        .dispatch(
            dispatch("chat", Some(Effort::High), &[]),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(
        built(&recorded),
        [
            ("chat-model".to_owned(), Some(Effort::Low)),
            ("chat-model".to_owned(), Some(Effort::High)),
        ]
    );
}

#[tokio::test]
async fn single_named_harness_target_refuses_an_unmappable_level_before_any_executor() {
    let dir = tempfile::tempdir().unwrap();
    let (service, recorded) = recording_service(dir.path());

    for (target, harness, effort) in [
        // Outside a non-empty level set.
        ("codex", HarnessKind::CodexCli, Effort::Max),
        // A harness that maps no effort at all.
        ("cursor", HarnessKind::from("cursor-cli"), Effort::High),
    ] {
        let error = service
            .dispatch(
                dispatch(target, Some(effort), &[]),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        let refusal = error
            .downcast_ref::<UnsupportedRequestEffort>()
            .unwrap_or_else(|| panic!("{target}: {error:#}"));
        assert_eq!(
            refusal.message(),
            harness.unsupported_request_effort_message(effort)
        );
        // An explicit request level is not a profile setting: the remedy
        // points at the request.
        assert!(
            !refusal.message().contains("profile"),
            "{}",
            refusal.message()
        );
        assert!(
            refusal.message().contains("request"),
            "{}",
            refusal.message()
        );
        assert!(!refusal.message().contains('/'), "{}", refusal.message());
    }
    assert!(built(&recorded).is_empty(), "nothing may be built");

    // A level the harness maps is admitted and reaches the executor.
    service
        .dispatch(
            dispatch("codex", Some(Effort::Xhigh), &[]),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        built(&recorded),
        [("codex-model".to_owned(), Some(Effort::Xhigh))]
    );
}

#[tokio::test]
async fn failover_chains_pass_the_request_level_to_kernel_admission() {
    let dir = tempfile::tempdir().unwrap();
    let (service, recorded) = recording_service(dir.path());

    // A primary outside its harness's levels is refused by kernel admission,
    // not by the up-front single-target check.
    let error = service
        .dispatch(
            dispatch("codex-then-chat", Some(Effort::Max), &[]),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        error.downcast_ref::<UnsupportedRequestEffort>().is_none(),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<VyaneError>().map(|error| error.kind),
        Some(ErrorKind::Unsupported),
        "{error:#}"
    );
    assert!(built(&recorded).is_empty());

    // A primary that maps no effort drops the level; the run proceeds.
    service
        .dispatch(
            dispatch("cursor-then-chat", Some(Effort::High), &[]),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(built(&recorded), [("cursor-model".to_owned(), None)]);
}

/// The run record names the effort level the leg that ran actually used:
/// the request level over the profile default, the profile default without a
/// request level, and nothing when admission dropped the level for a harness
/// that maps no effort or no level applied at all. A caller cannot forge it.
#[tokio::test]
async fn run_record_names_the_effort_applied_to_the_leg_that_ran() {
    let dir = tempfile::tempdir().unwrap();
    let (service, _recorded) = recording_service(dir.path());
    let applied = |outcome: &vyane_kernel::DispatchOutcome| {
        outcome
            .record
            .labels
            .get(vyane_core::APPLIED_EFFORT_LABEL)
            .cloned()
    };

    for (target, effort, expected) in [
        ("chat", Some(Effort::High), Some("high")),
        ("chat", None, Some("low")),
        ("chat-b", None, None),
        ("codex", Some(Effort::Xhigh), Some("xhigh")),
        // Dropped by kernel admission: cursor-cli maps no effort.
        ("cursor-then-chat", Some(Effort::High), None),
    ] {
        let outcome = service
            .dispatch(dispatch(target, effort, &[]), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            applied(&outcome).as_deref(),
            expected,
            "{target} with {effort:?}: {:?}",
            outcome.record.labels
        );
        let stored = JsonlLedger::new(dir.path().join("data").join("ledger.jsonl"))
            .query(vyane_core::RunQuery::default())
            .await
            .unwrap();
        let stored = stored
            .iter()
            .find(|record| record.run_id == outcome.record.run_id)
            .expect("ledger record");
        assert_eq!(
            stored
                .labels
                .get(vyane_core::APPLIED_EFFORT_LABEL)
                .map(String::as_str),
            expected
        );
    }

    let forged = service
        .dispatch(
            dispatch("chat-b", None, &["routing.applied_effort=max"]),
            CancellationToken::new(),
        )
        .await;
    assert!(forged.is_err(), "a reserved routing label was accepted");
}

#[tokio::test]
async fn auto_routes_with_the_request_level_on_every_leg() {
    let dir = tempfile::tempdir().unwrap();
    let (service, recorded) = recording_service(dir.path());

    let outcome = service
        .dispatch(
            dispatch("auto", Some(Effort::Xhigh), &["routing.candidates=chat"]),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome
            .record
            .labels
            .get("routing.effort")
            .map(String::as_str),
        Some("xhigh")
    );
    assert_eq!(
        built(&recorded),
        [("chat-model".to_owned(), Some(Effort::Xhigh))]
    );
}

#[tokio::test]
async fn broadcast_applies_the_request_level_to_every_target() {
    let dir = tempfile::tempdir().unwrap();
    let (service, recorded) = recording_service(dir.path());

    let results = service
        .broadcast(
            BroadcastParams {
                task: "reply with ok".into(),
                targets: "chat,chat-b".into(),
                workdir: None,
                sandbox: Sandbox::ReadOnly,
                system: None,
                timeout_secs: None,
                labels: Vec::new(),
                effort: Some(Effort::Medium),
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(results.iter().all(|(_, outcome)| outcome.is_ok()));
    let mut recorded = built(&recorded);
    recorded.sort();
    assert_eq!(
        recorded,
        [
            ("chat-b-model".to_owned(), Some(Effort::Medium)),
            ("chat-model".to_owned(), Some(Effort::Medium)),
        ]
    );
}

#[test]
fn planning_without_a_request_level_is_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let loaded = loaded(dir.path());
    for selector in ["chat", "codex-then-chat", "auto"] {
        let mut plain_task = TaskSpec::new("plan me");
        let mut effort_task = TaskSpec::new("plan me");
        let plain = plan_dispatch_with(&loaded, selector, &mut plain_task, None).unwrap();
        let same =
            plan_dispatch_with_effort(&loaded, selector, &mut effort_task, None, None).unwrap();
        assert_eq!(plain.selector, same.selector);
        assert_eq!(format!("{:?}", plain.chain), format!("{:?}", same.chain));
        assert_eq!(plain_task.labels, effort_task.labels);
    }
}

#[test]
fn direct_http_targets_accept_every_level() {
    let dir = tempfile::tempdir().unwrap();
    let loaded = loaded(dir.path());
    for effort in Effort::ALL {
        let mut task = TaskSpec::new("plan me");
        let mut plan = plan_dispatch_with(&loaded, "chat", &mut task, None).unwrap();
        apply_request_effort(&mut plan.chain, effort).unwrap();
        assert_eq!(plan.chain[0].params.effort, Some(effort));
    }
}
