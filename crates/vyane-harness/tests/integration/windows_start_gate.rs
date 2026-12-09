//! Windows lifecycle start gate for CLI harnesses.
//!
//! A lifecycle-controlled Windows harness leader is created suspended,
//! assigned to its kill-on-close Job Object, reported `Started`, and only then
//! resumed. These tests drive `ClaudeCodeHarness` against a std-only fake CLI
//! compiled from `test-support/gated_cli.rs`. Every process they observe or
//! clean up was started by the test and is identified by pid plus creation
//! time.
//!
//! Every harness run is bounded by [`GATE_RUN_BOUND`]. A containment
//! regression typically leaves a suspended leader that never exits; the bound
//! turns that into a failing test instead of a hung CI job, and the exact
//! cleanup list then terminates the leaders the test recorded.

#![allow(clippy::unwrap_used)]

#[path = "../../../../test-support/gated_cli_build.rs"]
mod gated_cli;

use std::future::Future;
use std::path::Path;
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

/// Outer bound for one harness run, including the observation windows above.
/// A healthy run finishes in a few seconds even on a loaded runner.
const GATE_RUN_BOUND: Duration = Duration::from_secs(60);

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

/// Fail, rather than hang, when a harness run does not finish in time.
async fn bounded<T>(what: &str, future: impl Future<Output = T>) -> T {
    match tokio::time::timeout(GATE_RUN_BOUND, future).await {
        Ok(output) => output,
        Err(_) => panic!(
            "{what} did not finish within {GATE_RUN_BOUND:?}; a start-gate containment \
             regression can leave a suspended leader that never exits"
        ),
    }
}

/// Watch the fixture directory for the leader's first side effect.
fn ran_within(directory: &Path, window: Duration) -> bool {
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

/// What a test saw while its `Started` callback was running.
#[derive(Clone, Copy, Debug)]
struct StartedObservation {
    leader: Birth,
    /// The leader was in a Job Object this process holds (the harness's job,
    /// not a job inherited from the test's launcher) when `Started` arrived.
    in_held_job: bool,
    /// The leader produced its first side effect within the observation
    /// window that starts at `Started`.
    ran_before_release: bool,
}

/// Record a `Started` event. The leader is added to the exact cleanup list
/// before anything else, so it is terminated even if the run later times out.
fn observe_started(
    directory: &Path,
    pid: u32,
    cleanup: &Mutex<ExactCleanup>,
    observed: &Mutex<Option<StartedObservation>>,
) {
    let leader = Birth::capture(pid);
    cleanup.lock().unwrap().0.push(leader);
    let in_held_job = vyane_core::proc::process_in_held_job(pid)
        .unwrap_or_else(|error| panic!("query job membership of the leader: {error}"));
    let ran_before_release = ran_within(directory, UNGATED_OBSERVATION_WINDOW);
    *observed.lock().unwrap() = Some(StartedObservation {
        leader,
        in_held_job,
        ran_before_release,
    });
}

/// Failure injected between spawn and the durable controller record: the
/// `Started` report fails. The leader exists while the report runs, never
/// executes its first instruction, and is gone when the run returns.
#[tokio::test]
async fn failed_started_record_never_releases_the_suspended_leader() {
    let directory = tempfile::tempdir().unwrap();
    let binary = build_gated_cli(directory.path(), "claude", "answer");
    let cleanup = Arc::new(Mutex::new(ExactCleanup::default()));
    let _kill_recorded = KillRecordedOnDrop(Arc::clone(&cleanup));
    let observed = Arc::new(Mutex::new(None::<StartedObservation>));
    let stopped = Arc::new(AtomicUsize::new(0));
    let reporter = {
        let directory = directory.path().to_path_buf();
        let cleanup = Arc::clone(&cleanup);
        let observed = Arc::clone(&observed);
        let stopped = Arc::clone(&stopped);
        HarnessLifecycleReporter::new(move |event| match event {
            HarnessLifecycleEvent::Started { pid, pgid } => {
                assert_eq!(i64::from(pid), i64::from(pgid));
                observe_started(&directory, pid, &cleanup, &observed);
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

    let error = bounded(
        "failed-Started run",
        ClaudeCodeHarness::with_binary(binary.to_string_lossy())
            .run(job(reporter), CancellationToken::new()),
    )
    .await
    .unwrap_err();

    let started = observed.lock().unwrap().take().expect("Started");
    assert_eq!(error.kind, ErrorKind::SpawnFailed, "{error}");
    assert!(
        started.in_held_job,
        "the leader was not in the harness Job Object when Started was reported"
    );
    assert!(
        !started.ran_before_release,
        "the harness ran before its controller identity was recorded"
    );
    assert!(
        started.leader.wait_dead(Duration::from_secs(5)),
        "the suspended leader survived a failed Started record"
    );
    assert!(!ran(directory.path()), "a refused leader was released");
    assert_eq!(stopped.load(Ordering::SeqCst), 1);
}

/// The leader is suspended and inside its job while `Started` is published,
/// runs only after the gate is released, and its job is empty when `Stopped`
/// is reported.
#[tokio::test]
async fn gated_leader_runs_only_after_started_and_reports_an_empty_job() {
    for stream in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let binary = build_gated_cli(directory.path(), "claude", "answer");
        let cleanup = Arc::new(Mutex::new(ExactCleanup::default()));
        let _kill_recorded = KillRecordedOnDrop(Arc::clone(&cleanup));
        let observed = Arc::new(Mutex::new(None::<StartedObservation>));
        let events = Arc::new(Mutex::new(Vec::new()));
        let reporter = {
            let directory = directory.path().to_path_buf();
            let cleanup = Arc::clone(&cleanup);
            let observed = Arc::clone(&observed);
            let events = Arc::clone(&events);
            HarnessLifecycleReporter::new(move |event| {
                if let HarnessLifecycleEvent::Started { pid, .. } = event {
                    // The whole observation window elapses before this
                    // callback returns, i.e. before the harness may release
                    // the gate. A leader resumed early is caught here.
                    observe_started(&directory, pid, &cleanup, &observed);
                }
                events.lock().unwrap().push(event);
                Ok(())
            })
        };
        let harness = ClaudeCodeHarness::with_binary(binary.to_string_lossy());
        let outcome = if stream {
            bounded(
                "streamed gated run",
                harness.run_stream(job(reporter), CancellationToken::new(), Box::new(|_| {})),
            )
            .await
        } else {
            bounded(
                "gated run",
                harness.run(job(reporter), CancellationToken::new()),
            )
            .await
        };

        // Judge the Started observation before the run result: an early
        // release can also make the later release step fail.
        let started = observed
            .lock()
            .unwrap()
            .take()
            .expect("the Started observation never ran");
        assert!(
            started.in_held_job,
            "the leader was not in the harness Job Object when Started was reported (stream: {stream})"
        );
        assert!(
            !started.ran_before_release,
            "the leader ran before Started was published (stream: {stream})"
        );
        let outcome = outcome.unwrap();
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
        assert_eq!(*pid, started.leader.pid);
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
    let cleanup = Arc::new(Mutex::new(ExactCleanup::default()));
    let _kill_recorded = KillRecordedOnDrop(Arc::clone(&cleanup));
    let observed = Arc::new(Mutex::new(None::<StartedObservation>));
    let reporter = {
        let directory = directory.path().to_path_buf();
        let allowed = Arc::clone(&allowed);
        let cleanup = Arc::clone(&cleanup);
        let observed = Arc::clone(&observed);
        HarnessLifecycleReporter::new(move |event| {
            if let HarnessLifecycleEvent::Started { pid, .. } = event {
                observe_started(&directory, pid, &cleanup, &observed);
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

    let error = bounded(
        "revoked-authority run",
        ClaudeCodeHarness::with_binary(binary.to_string_lossy()).run_scoped(
            job(reporter),
            context,
            CancellationToken::new(),
        ),
    )
    .await
    .unwrap_err();

    let started = observed.lock().unwrap().take().expect("Started");
    assert_eq!(error.kind, ErrorKind::Conflict, "{error}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        started.in_held_job,
        "the leader was not in the harness Job Object when Started was reported"
    );
    assert!(
        !started.ran_before_release,
        "the harness ran before its release was authorized"
    );
    assert!(started.leader.wait_dead(Duration::from_secs(5)));
    assert!(!ran(directory.path()), "a revoked leader was released");
}

/// Cancelling a released gated run terminates its whole job: the leader and
/// the grandchild it started.
#[tokio::test]
async fn cancel_terminates_the_gated_leader_and_its_grandchild() {
    let directory = tempfile::tempdir().unwrap();
    let binary = build_gated_cli(directory.path(), "claude", "tree");
    let cleanup = Arc::new(Mutex::new(ExactCleanup::default()));
    let _kill_recorded = KillRecordedOnDrop(Arc::clone(&cleanup));
    let observed = Arc::new(Mutex::new(None::<StartedObservation>));
    let reporter = {
        let directory = directory.path().to_path_buf();
        let cleanup = Arc::clone(&cleanup);
        let observed = Arc::clone(&observed);
        HarnessLifecycleReporter::new(move |event| {
            if let HarnessLifecycleEvent::Started { pid, .. } = event {
                observe_started(&directory, pid, &cleanup, &observed);
            }
            Ok(())
        })
    };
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
    // Abort (and so drop) the harness future if the test fails early.
    let _abort = AbortOnDrop(run.abort_handle());

    let grandchild_file = directory.path().join("grandchild.pid");
    let ready = tokio::task::spawn_blocking(move || {
        wait_for_pid_file(&grandchild_file, Duration::from_secs(30))
    });
    let grandchild = tokio::select! {
        pid = ready => pid.unwrap().expect("grandchild pid was never published"),
        result = &mut run => panic!("gated harness exited before its tree was ready: {result:?}"),
    };
    let grandchild = Birth::capture(grandchild);
    cleanup.lock().unwrap().0.push(grandchild);
    let leader = wait_for_pid_file(&directory.path().join("leader.pid"), Duration::ZERO)
        .expect("leader pid");
    let started = observed
        .lock()
        .unwrap()
        .take()
        .expect("Started was not observed before the tree ran");
    assert_eq!(started.leader.pid, leader);
    assert!(
        started.in_held_job,
        "the leader was not in the harness Job Object when Started was reported"
    );
    assert!(
        !started.ran_before_release,
        "the leader ran before Started was published"
    );

    cancel.cancel();
    let error = bounded("cancelled gated run", &mut run)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Cancelled, "{error}");
    assert!(
        started.leader.wait_dead(Duration::from_secs(5)),
        "gated leader survived cancellation"
    );
    assert!(
        grandchild.wait_dead(Duration::from_secs(5)),
        "grandchild survived cancellation of the gated job"
    );
}

/// Terminates every generation recorded in a shared cleanup list when the
/// test's own handle is dropped, even while a reporter callback still holds
/// the list. On a failed assertion this runs while the test future unwinds,
/// before the runtime shuts down and waits for blocking pipe drains that a
/// surviving fixture process would otherwise keep open forever. The callback's
/// clone never kills, so cleanup cannot mask a process that outlived the run.
struct KillRecordedOnDrop(Arc<Mutex<ExactCleanup>>);

impl Drop for KillRecordedOnDrop {
    fn drop(&mut self) {
        let recorded = std::mem::take(
            &mut self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0,
        );
        drop(ExactCleanup(recorded));
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
