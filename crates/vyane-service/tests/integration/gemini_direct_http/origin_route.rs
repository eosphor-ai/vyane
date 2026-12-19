use super::*;
use std::path::Path;
use vyane_core::origin::DispatchOrigin;
use vyane_core::{CancellationToken, RunStatus, SessionRef, TaskSpec};
use vyane_kernel::{Dispatcher, OriginDispatch};
use vyane_ledger::origin::FsOriginStore;
use vyane_ledger::{FsSessionStore, JsonlLedger};

async fn server() -> Loopback {
    Loopback::start(json_reply(
        200,
        r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"reply"}]},"finishReason":"STOP"}]}"#,
    ))
    .await
}

fn reopen(root: &Path, factory: AssemblerFactory) -> Dispatcher {
    Dispatcher::new(
        Arc::new(factory),
        Arc::new(JsonlLedger::new(root.join("runs.jsonl"))),
        Arc::new(FsSessionStore::new(root.join("sessions"))),
    )
}

async fn resume(
    root: &Path,
    factory: AssemblerFactory,
    bound: BoundTarget,
    key: &str,
) -> vyane_core::Result<OriginDispatch> {
    let dispatcher = reopen(root, factory);
    let mut task = TaskSpec::new(key);
    task.session = Some(SessionRef::new("topic"));
    let plan = dispatcher.prepare(&task, vec![bound])?;
    dispatcher
        .dispatch_prepared_once(
            &task,
            plan,
            CancellationToken::new(),
            &DispatchOrigin::new("chat", key)?,
            &FsOriginStore::new(root.join("origins")),
        )
        .await
}

async fn seed(root: &Path, server: &Loopback) {
    let (factory, bound) = factory_and_bound(server.base_url());
    let mut task = TaskSpec::new("first-marker");
    task.session = Some(SessionRef::new("topic"));
    let first = reopen(root, factory)
        .dispatch(&task, vec![bound], CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(first.record.status, RunStatus::Success);
    assert!(first.persistence.is_complete());
    let (factory, bound) = factory_and_bound(server.base_url());
    assert!(matches!(
        resume(root, factory, bound, "second-marker").await,
        Ok(OriginDispatch::Executed { outcome, .. }) if outcome.record.status == RunStatus::Success
    ));
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn same_target_at_a_new_address_cannot_receive_history() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = server().await;
    let b = server().await;
    seed(root, &a).await;

    let (original, first) = factory_and_bound(a.base_url());
    let (changed, second) = factory_and_bound(b.base_url());
    assert_eq!(first.target, second.target);
    assert_ne!(a.addr, b.addr);
    let denied = resume(root, changed, second, "changed").await;
    assert_eq!(b.requests().len(), 0);
    assert!(denied.is_err());
    let OriginDispatch::Replay(receipt) = resume(root, original, first, "changed").await.unwrap()
    else {
        panic!("an unresolved claim must not dispatch again");
    };
    assert_eq!(receipt.status, None);
    assert!(!receipt.retryable());
    assert_eq!(a.requests().len(), 2);

    let (factory, bound) = factory_and_bound(a.base_url());
    assert!(matches!(
        resume(root, factory, bound, "third").await,
        Ok(OriginDispatch::Executed { outcome, .. }) if outcome.record.status == RunStatus::Success
    ));
    let requests = a.requests();
    assert_eq!(requests.len(), 3);
    let body: serde_json::Value = serde_json::from_str(&requests[2].body).unwrap();
    let turns = body["contents"].as_array().unwrap();
    assert_eq!(turns.len(), 5);
    assert_eq!(turns[0]["parts"][0]["text"], "first-marker");
    assert_eq!(turns[2]["parts"][0]["text"], "second-marker");
    assert_eq!(turns[4]["parts"][0]["text"], "third");
    assert_private_records(
        root,
        &[&a.addr.to_string(), &b.addr.to_string(), KEY, KEY_ENV],
    );
}

fn assert_private_records(root: &Path, excluded: &[&str]) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_private_records(&path, excluded);
        } else {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                excluded
                    .iter()
                    .all(|value| find(&bytes, value.as_bytes()).is_none())
            );
        }
    }
}

#[tokio::test]
async fn bound_endpoint_must_match_the_factory_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = server().await;
    let b = server().await;
    seed(root, &a).await;
    let (factory_a, bound_a) = factory_and_bound(a.base_url());
    let (factory_b, bound_b) = factory_and_bound(b.base_url());
    let changed_config = resume(root, factory_b, bound_a, "config").await;
    let changed_endpoint = resume(root, factory_a, bound_b, "endpoint").await;
    assert_eq!(a.requests().len(), 2);
    assert_eq!(b.requests().len(), 0);
    assert!(changed_config.is_err());
    assert!(changed_endpoint.is_err());
}
