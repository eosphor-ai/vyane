use super::*;
use std::path::Path;
use vyane_core::origin::{DispatchOrigin, OriginClaim, OriginReceipt, OriginStore};
use vyane_kernel::OriginDispatch;
use vyane_ledger::origin::FsOriginStore;

async fn submit(d: &Dispatcher, root: &Path, id: &str) -> Result<OriginDispatch> {
    let task = TaskSpec::new("private prompt");
    let prepared = d.prepare(&task, vec![http_target("provider", "model")])?;
    d.dispatch_prepared_once(
        &task,
        prepared,
        CancellationToken::new(),
        &DispatchOrigin::new("source", id)?,
        &FsOriginStore::new(root.join("origins")),
    )
    .await
}

#[tokio::test]
async fn ledger_failure_keeps_success_and_blocks_resubmission_after_reopen() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("private answer"));
    let probe = factory.probe();
    let factory = factory.into_arc();
    let ledger = ErroringLedger::new();
    let restart = || {
        Dispatcher::new(
            factory.clone(),
            Arc::new(ledger.clone()),
            Arc::new(MockSessions::new()),
        )
    };
    let result = submit(&restart(), root.path(), "work").await.unwrap();
    assert!(!result.retryable());
    let OriginDispatch::Executed {
        outcome,
        receipt_saved,
    } = result
    else {
        panic!("first call")
    };
    assert_eq!(outcome.output.as_deref(), Some("private answer"));
    assert_eq!(outcome.record.status, RunStatus::Success);
    assert!(!outcome.persistence.is_complete());
    let replay = submit(&restart(), root.path(), "work").await.unwrap();
    assert_eq!(probe.chat_requests().len(), 1);
    assert_eq!(ledger.append_calls(), 1);
    assert!(receipt_saved);
    let OriginDispatch::Replay(receipt) = replay else {
        panic!("repeat executed")
    };
    assert_eq!(receipt.run_id, outcome.record.run_id);
    assert_eq!(receipt.status, Some(RunStatus::Success));
    assert!(!receipt.persistence_complete);
    assert!(!receipt.retryable());
}

#[tokio::test]
async fn live_and_abandoned_claims_never_start_a_second_call() {
    let root = tempfile::tempdir().unwrap();
    let entered = Arc::new(tokio::sync::Barrier::new(2));
    let factory = MockFactory::new().on(
        "model",
        Behaviour::Block {
            entered: entered.clone(),
            release: Arc::new(tokio::sync::Notify::new()),
            then: Box::new(Behaviour::succeed("never delivered")),
        },
    );
    let probe = factory.probe();
    let ledger = MockLedger::new();
    let d = dispatcher(factory.into_arc(), ledger.clone(), MockSessions::new());
    let run_id = {
        let first = submit(&d, root.path(), "lost");
        tokio::pin!(first);
        tokio::select! {
            _ = entered.wait() => {},
            result = &mut first => panic!("first call exited before entering: {result:?}"),
        }
        let OriginDispatch::Replay(receipt) =
            tokio::time::timeout(Duration::from_secs(5), submit(&d, root.path(), "lost"))
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("live duplicate executed")
        };
        assert_eq!(receipt.status, None);
        assert!(!receipt.persistence_complete);
        // Drop the first future after entering the provider, before a terminal record.
        receipt.run_id
    };
    let replacement = MockFactory::new().on("model", Behaviour::succeed("unexpected"));
    let make_calls = replacement.make_calls();
    let restarted = dispatcher(replacement.into_arc(), ledger.clone(), MockSessions::new());
    let OriginDispatch::Replay(receipt) = submit(&restarted, root.path(), "lost").await.unwrap()
    else {
        panic!("abandoned duplicate executed")
    };
    assert_eq!(receipt.run_id, run_id);
    assert_eq!(receipt.status, None);
    assert_eq!(make_calls.load(Ordering::SeqCst), 0);
    assert_eq!(probe.chat_requests().len(), 1);
    assert_eq!(ledger.append_count(), 0);
}

#[tokio::test]
async fn independent_stores_race_for_one_execution_per_owner_and_key() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("ok"));
    let probe = factory.probe();
    let ledger = MockLedger::new();
    let d = dispatcher(factory.into_arc(), ledger.clone(), MockSessions::new());
    let results = futures::future::join_all((0..8).map(|_| submit(&d, root.path(), "item"))).await;
    let mut winners = 0;
    assert_eq!(ledger.append_count(), 1);
    let id = &ledger.records()[0].run_id;
    for result in results {
        match result.unwrap() {
            OriginDispatch::Executed {
                outcome,
                receipt_saved,
            } => {
                assert!(receipt_saved);
                assert_eq!(&outcome.record.run_id, id);
                winners += 1;
            }
            OriginDispatch::Replay(receipt) => assert_eq!(&receipt.run_id, id),
        }
    }
    assert_eq!(winners, 1);
    for (owner, key) in [("local", "Item"), ("other", "item")] {
        let other = d.clone().with_owner(owner);
        let OriginDispatch::Executed { outcome, .. } =
            submit(&other, root.path(), key).await.unwrap()
        else {
            panic!("keys aliased")
        };
        assert_ne!(&outcome.record.run_id, id);
        assert_eq!(outcome.record.owner, owner);
    }
    assert_eq!(probe.chat_requests().len(), 3);
}

#[test]
fn source_components_are_bounded_and_not_normalized() {
    for bad in ["", " x", "x ", "-x", "x/y", "ß", &"x".repeat(129)] {
        assert!(DispatchOrigin::new(bad, "id").is_err());
        assert!(DispatchOrigin::new("ns", bad).is_err());
    }
    assert!(DispatchOrigin::new("a:b.c_d-e", &"0".repeat(128)).is_ok());
}

#[tokio::test]
async fn only_the_reserved_run_can_publish_one_terminal_state() {
    let root = tempfile::tempdir().unwrap();
    let store = FsOriginStore::new(root.path().join("origins"));
    let origin = DispatchOrigin::new("a:b", "c").unwrap();
    let different = DispatchOrigin::new("a", "b:c").unwrap();
    let first = uuid::Uuid::now_v7().to_string();
    let second = uuid::Uuid::now_v7().to_string();
    for (key, run) in [(&origin, &first), (&different, &second)] {
        assert!(matches!(
            store.claim("local", key, run).await.unwrap(),
            OriginClaim::Reserved
        ));
    }
    let mut receipt = OriginReceipt {
        run_id: second.clone(),
        status: Some(RunStatus::Success),
        persistence_complete: true,
    };
    assert!(
        store
            .finish("local", &origin, receipt.clone())
            .await
            .is_err()
    );
    receipt.run_id = first;
    store
        .finish("local", &origin, receipt.clone())
        .await
        .unwrap();
    receipt.status = Some(RunStatus::Error);
    assert!(store.finish("local", &origin, receipt).await.is_err());
    let OriginClaim::Replay(saved) = store.claim("local", &origin, &second).await.unwrap() else {
        panic!("terminal state replaced")
    };
    assert_eq!(saved.status, Some(RunStatus::Success));
    assert!(saved.persistence_complete);
}

#[tokio::test]
async fn continuation_requires_an_existing_owner_and_target_under_lease() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("answer"));
    let probe = factory.probe();
    let d = Dispatcher::new(
        factory.into_arc(),
        Arc::new(MockLedger::new()),
        Arc::new(FsSessionStore::new(root.path().join("sessions"))),
    );
    let mut task = TaskSpec::new("first");
    task.session = Some(SessionRef::new("topic"));
    d.dispatch(
        &task,
        vec![http_target("provider", "model")],
        CancellationToken::new(),
    )
    .await
    .unwrap();
    task.prompt = "second".into();
    let store = FsOriginStore::new(root.path().join("origins"));
    for (owner, provider, id) in [
        ("other", "provider", "foreign"),
        ("local", "other", "drift"),
        ("local", "provider", "valid"),
    ] {
        let scoped = d.clone().with_owner(owner);
        let prepared = scoped
            .prepare(&task, vec![http_target(provider, "model")])
            .unwrap();
        let result = scoped
            .dispatch_prepared_once(
                &task,
                prepared,
                CancellationToken::new(),
                &DispatchOrigin::new("chat", id).unwrap(),
                &store,
            )
            .await;
        if id == "valid" {
            assert!(matches!(result, Ok(OriginDispatch::Executed { .. })));
        } else {
            assert!(result.is_err());
            assert_eq!(probe.chat_requests().len(), 1);
        }
    }
    let requests = probe.chat_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1]
            .messages
            .iter()
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>(),
        ["first", "answer", "second"]
    );
}

#[tokio::test]
async fn corrupt_claim_is_never_treated_as_a_new_request() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("private answer"));
    let probe = factory.probe();
    let d = dispatcher(factory.into_arc(), MockLedger::new(), MockSessions::new());
    submit(&d, root.path(), "work").await.unwrap();
    let file = std::fs::read_dir(root.path().join("origins"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "json"))
        .unwrap();
    let bytes = std::fs::read_to_string(&file).unwrap();
    assert!(!bytes.contains("private"));
    std::fs::write(file, "{").unwrap();
    assert!(submit(&d, root.path(), "work").await.is_err());
    assert_eq!(probe.chat_requests().len(), 1);
}

#[tokio::test]
async fn unverified_native_handle_and_multiple_targets_never_execute() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("unexpected"));
    let make_calls = factory.make_calls();
    let d = dispatcher(factory.into_arc(), MockLedger::new(), MockSessions::new());
    for resume in [false, true] {
        let mut task = TaskSpec::new("test");
        let mut targets = vec![cli_target("provider", "model")];
        if resume {
            task.native_resume = Some("unknown".into());
        } else {
            targets.push(http_target("other", "model"));
        }
        let prepared = d.prepare(&task, targets).unwrap();
        let result = d
            .dispatch_prepared_once(
                &task,
                prepared,
                CancellationToken::new(),
                &DispatchOrigin::new("source", "id").unwrap(),
                &FsOriginStore::new(root.path().join("origins")),
            )
            .await;
        assert!(result.is_err());
    }
    assert_eq!(make_calls.load(Ordering::SeqCst), 0);
}

struct FinishFails(FsOriginStore);

#[async_trait]
impl OriginStore for FinishFails {
    async fn claim(
        &self,
        owner: &str,
        origin: &DispatchOrigin,
        run_id: &str,
    ) -> Result<OriginClaim> {
        self.0.claim(owner, origin, run_id).await
    }

    async fn finish(&self, _: &str, _: &DispatchOrigin, _: OriginReceipt) -> Result<()> {
        Err(VyaneError::new(ErrorKind::Io, "receipt write failed"))
    }
}

#[tokio::test]
async fn failed_receipt_publish_preserves_output_and_leaves_claim_unknown() {
    let root = tempfile::tempdir().unwrap();
    let factory = MockFactory::new().on("model", Behaviour::succeed("ok"));
    let probe = factory.probe();
    let d = dispatcher(factory.into_arc(), MockLedger::new(), MockSessions::new());
    let task = TaskSpec::new("request");
    let prepared = d
        .prepare(&task, vec![http_target("provider", "model")])
        .unwrap();
    let result = d
        .dispatch_prepared_once(
            &task,
            prepared,
            CancellationToken::new(),
            &DispatchOrigin::new("source", "id").unwrap(),
            &FinishFails(FsOriginStore::new(root.path().join("origins"))),
        )
        .await
        .unwrap();
    let OriginDispatch::Executed {
        outcome,
        receipt_saved,
    } = result
    else {
        panic!("first call")
    };
    assert!(!receipt_saved);
    assert_eq!(outcome.output.as_deref(), Some("ok"));
    assert!(outcome.persistence.is_complete());
    let OriginDispatch::Replay(receipt) = submit(&d, root.path(), "id").await.unwrap() else {
        panic!("lost receipt caused redispatch")
    };
    assert_eq!(receipt.status, None);
    assert_eq!(receipt.run_id, outcome.record.run_id);
    assert_eq!(probe.chat_requests().len(), 1);
}

// The child exits while its mock provider owns the in-flight request.
// The parent opens the store from a different process, with a fresh dispatcher.
#[tokio::test]
async fn process_loss_after_provider_entry_leaves_a_non_retryable_claim() {
    const CHILD: &str = "VYANE_ORIGIN_LOSS_TEST_DIR";
    if let Some(path) = std::env::var_os(CHILD) {
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let factory = MockFactory::new().on(
            "model",
            Behaviour::Block {
                entered: entered.clone(),
                release: Arc::new(tokio::sync::Notify::new()),
                then: Box::new(Behaviour::succeed("never delivered")),
            },
        );
        let probe = factory.probe();
        let d = dispatcher(factory.into_arc(), MockLedger::new(), MockSessions::new());
        tokio::select! {
            _ = entered.wait() => {
                assert_eq!(probe.chat_requests().len(), 1);
                std::process::exit(42);
            },
            result = submit(&d, Path::new(&path), "lost") => panic!("unexpected result: {result:?}"),
        }
    }
    let root = tempfile::tempdir().unwrap();
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "acceptance::origin::process_loss_after_provider_entry_leaves_a_non_retryable_claim",
    ])
    .current_dir(root.path())
    .env_clear()
    .env(CHILD, root.path());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    }
    let output = cmd.output().unwrap();
    assert_eq!(output.status.code(), Some(42), "{output:?}");
    let factory = MockFactory::new().on("model", Behaviour::succeed("unexpected"));
    let probe = factory.probe();
    let d = dispatcher(factory.into_arc(), MockLedger::new(), MockSessions::new());
    let OriginDispatch::Replay(receipt) = submit(&d, root.path(), "lost").await.unwrap() else {
        panic!("process loss caused redispatch")
    };
    assert!(receipt.status.is_none());
    assert!(!receipt.retryable());
    assert!(probe.chat_requests().is_empty());
}
