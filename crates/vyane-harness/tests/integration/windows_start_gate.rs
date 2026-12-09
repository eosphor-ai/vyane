//! Windows lifecycle start gate for CLI harnesses.
//!
//! A lifecycle-controlled Windows harness leader is created suspended,
//! assigned to its kill-on-close Job Object, reported `Started`, and only then
//! resumed. These tests drive `ClaudeCodeHarness` against a std-only fake CLI
//! compiled from `test-support/gated_cli.rs`. Every process they observe or
//! clean up was started by the test and is identified by pid plus creation
//! time.

#![allow(clippy::unwrap_used)]

#[path = "../../../../test-support/gated_cli_build.rs"]
mod gated_cli;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gated_cli::{Birth, ExactCleanup, build_gated_cli, ran, wait_for_pid_file};
use tokio_util::sync::CancellationToken;
use vyane_core::env::EnvPolicy;
use vyane_core::error::ErrorKind;
use vyane_core::target::{ModelId, Protocol, Sandbox};
use vyane_core::task::GenParams;
use vyane_core::traits::{Harness, HarnessExecutionContext, HarnessJob};
use vyane_core::{HarnessLifecycleEvent, HarnessLifecycleReporter, HarnessSpawnAuthority};
use vyane_harness::ClaudeCodeHarness;

/// How long a `Started` callback watches for the fixture's first side effect.
/// The fixture creates its marker within milliseconds of running; a leader
/// that was not held suspended would be caught here. This is an observation
/// window for a negative property, not synchronisation.
const UNGATED_OBSERVATION_WINDOW: Duration = Duration::from_secs(2);

fn job(reporter: HarnessLifecycleReporter) -> HarnessJob {
    HarnessJob {
        prompt: "gated prompt".into(),
        model: ModelId::new("fixture-model"),
        protocol: Protocol::AnthropicMessages,
        endpoint: None,
        params: GenParams::default(),
        workdir: None,
        sandbox: Sandbox::ReadOnly,
        resume: None,
        env: EnvPolicy::scrubbed(),
        timeout: Some(Duration::from_secs(60)),
        harness_lifecycle_reporter: Some(reporter),
    }
}

/// Watch the fixture directory for the leader's first side effect.
fn ran_within(directory: &std::path::Path, window: Duration) -> bool {
    let deadline = Instant::now() + window;
    loop {
        if ran(directory) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Failure injected between spawn and the durable controller record: the
/// `Started` report fails. The leader exists while the report runs, never
/// executes its first instruction, and is gone when the run returns.
#[tokio::test]
async fn failed_started_record_never_releases_the_suspended_leader() {
    let directory = tempfile::tempdir().unwrap();
    let binary = build_gated_cli(directory.path(), "claude", "answer");
    let observed = Arc::new(Mutex::new(None::<(Birth, bool)>));
    let stopped = Arc::new(AtomicUsize::new(0));
    let reporter = {
        let directory = directory.path().to_path_buf();
        let observed = Arc::clone(&observed);
        let stopped = Arc::clone(&stopped);
        HarnessLifecycleReporter::new(move |event| match event {
            HarnessLifecycleEvent::Started { pid, pgid } => {
                assert_eq!(i64::from(pid), i64::from(pgid));
                let leader = Birth::capture(pid);
                let ran_before_record = ran_within(&directory, UNGATED_OBSERVATION_WINDOW);
                *observed.lock().unwrap() = Some((leader, ran_before_record));
                Err(vyane_core::VyaneError::new(
                    ErrorKind::Io,
                    "injected controller record failure",
                ))
            }
            HarnessLifecycleEvent::Stopped { .. } => {
                stopped.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
    };

    let error = ClaudeCodeHarness::with_binary(binary.to_string_lossy())
        .run(job(reporter), CancellationToken::new())
        .await
        .unwrap_err();

    let (leader, ran_before_record) = observed.lock().unwrap().take().expect("Started");
    let _cleanup = ExactCleanup(vec![leader]);
    assert_eq!(error.kind, ErrorKind::SpawnFailed, "{error}");
    assert!(
        !ran_before_record,
        "the harness ran before its controller identity was recorded"
    );
    assert!(
        leader.wait_dead(Duration::from_secs(5)),
        "the suspended leader survived a failed Started record"
    );
    assert!(!ran(directory.path()), "a refused leader was released");
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
}

/// The leader is suspended while `Started` is published, runs only after the
/// gate is released, and its job is empty when `Stopped` is reported.
#[tokio::test]
async fn gated_leader_runs_only_after_started_and_reports_an_empty_job() {
    for stream in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let binary = build_gated_cli(directory.path(), "claude", "answer");
        let events = Arc::new(Mutex::new(Vec::new()));
        let reporter = {
            let directory = directory.path().to_path_buf();
            let events = Arc::clone(&events);
            HarnessLifecycleReporter::new(move |event| {
                if matches!(event, HarnessLifecycleEvent::Started { .. }) {
                    assert!(
                        !ran(&directory),
                        "the leader ran before Started was published"
                    );
                }
                events.lock().unwrap().push(event);
                Ok(())
            })
        };
        let harness = ClaudeCodeHarness::with_binary(binary.to_string_lossy());
        let outcome = if stream {
            harness
                .run_stream(job(reporter), CancellationToken::new(), Box::new(|_| {}))
                .await
        } else {
            harness.run(job(reporter), CancellationToken::new()).await
        }
        .unwrap();

        assert_eq!(outcome.text, "gated final");
        assert_eq!(outcome.exit_code, 0);
        assert!(ran(directory.path()), "the released leader never ran");
        let events = events.lock().unwrap().clone();
        let [
            HarnessLifecycleEvent::Started { pid, .. },
            HarnessLifecycleEvent::Stopped {
                pid: stopped_pid,
                group_empty,
                ..
            },
        ] = events.as_slice()
        else {
            panic!("unexpected lifecycle events: {events:?}");
        };
        assert_eq!(pid, stopped_pid);
        assert!(*group_empty, "Stopped must report an empty job");
        let leader = wait_for_pid_file(&directory.path().join("leader.pid"), Duration::ZERO)
            .expect("leader pid");
        assert_eq!(leader, *pid, "the reported pid is the leader that ran");
    }
}

/// The spawn authority is checked again at the release boundary. Revoking it
/// while the leader is suspended means the leader never runs.
#[tokio::test]
async fn revoked_spawn_authority_at_release_never_runs_the_leader() {
    let directory = tempfile::tempdir().unwrap();
    let binary = build_gated_cli(directory.path(), "claude", "answer");
    let allowed = Arc::new(AtomicBool::new(true));
    let leader = Arc::new(Mutex::new(None::<(Birth, bool)>));
    let reporter = {
        let directory = directory.path().to_path_buf();
        let allowed = Arc::clone(&allowed);
        let leader = Arc::clone(&leader);
        HarnessLifecycleReporter::new(move |event| {
            if let HarnessLifecycleEvent::Started { pid, .. } = event {
                let birth = Birth::capture(pid);
                let ran_before_release = ran_within(&directory, UNGATED_OBSERVATION_WINDOW);
                *leader.lock().unwrap() = Some((birth, ran_before_release));
                allowed.store(false, Ordering::SeqCst);
            }
            Ok(())
        })
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let context = {
        let calls = Arc::clone(&calls);
        let allowed = Arc::clone(&allowed);
        HarnessExecutionContext::with_spawn_authority(HarnessSpawnAuthority::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            allowed.load(Ordering::SeqCst)
        }))
    };

    let error = ClaudeCodeHarness::with_binary(binary.to_string_lossy())
        .run_scoped(job(reporter), context, CancellationToken::new())
        .await
        .unwrap_err();

    let (leader, ran_before_release) = leader.lock().unwrap().take().expect("Started");
    let _cleanup = ExactCleanup(vec![leader]);
    assert_eq!(error.kind, ErrorKind::Conflict, "{error}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        !ran_before_release,
        "the harness ran before its release was authorized"
    );
    assert!(leader.wait_dead(Duration::from_secs(5)));
    assert!(!ran(directory.path()), "a revoked leader was released");
}

/// Cancelling a released gated run terminates its whole job: the leader and
/// the grandchild it started.
#[tokio::test]
async fn cancel_terminates_the_gated_leader_and_its_grandchild() {
    let directory = tempfile::tempdir().unwrap();
    let binary = build_gated_cli(directory.path(), "claude", "tree");
    let reporter = HarnessLifecycleReporter::new(|_| Ok(()));
    let cancel = CancellationToken::new();
    let mut run = tokio::spawn({
        let cancel = cancel.clone();
        let binary = binary.to_string_lossy().into_owned();
        async move {
            ClaudeCodeHarness::with_binary(binary)
                .run(job(reporter), cancel)
                .await
        }
    });

    let grandchild_file = directory.path().join("grandchild.pid");
    let ready = tokio::task::spawn_blocking(move || {
        wait_for_pid_file(&grandchild_file, Duration::from_secs(30))
    });
    let grandchild = tokio::select! {
        pid = ready => pid.unwrap().expect("grandchild pid was never published"),
        result = &mut run => panic!("gated harness exited before its tree was ready: {result:?}"),
    };
    let leader = wait_for_pid_file(&directory.path().join("leader.pid"), Duration::ZERO)
        .expect("leader pid");
    let leader = Birth::capture(leader);
    let grandchild = Birth::capture(grandchild);
    let _cleanup = ExactCleanup(vec![leader, grandchild]);

    cancel.cancel();
    let error = run.await.unwrap().unwrap_err();
    assert_eq!(error.kind, ErrorKind::Cancelled, "{error}");
    assert!(
        leader.wait_dead(Duration::from_secs(5)),
        "gated leader survived cancellation"
    );
    assert!(
        grandchild.wait_dead(Duration::from_secs(5)),
        "grandchild survived cancellation of the gated job"
    );
}
