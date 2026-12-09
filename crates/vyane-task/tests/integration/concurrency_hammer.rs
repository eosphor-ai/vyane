#![allow(clippy::unwrap_used)]

//! Same-process multi-connection hammers for `SqliteTaskStore` and
//! `SqliteDispatchStore`.
//!
//! Both stores open short-lived `SQLITE_OPEN_NO_MUTEX` WAL connections per
//! operation and serialize same-process connection lifetimes with a per-file
//! mutex so overlapping opens and closes cannot deadlock SQLite's Unix VFS
//! (`unixBigLock` vs `unixInodeInfo.pLockMutex`) past the 5s busy timeout.
//!
//! Default runtime is a few seconds for CI; raise `VYANE_STORE_HAMMER_MS` for
//! longer probes.

use crate::common;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use vyane_task::{
    ControllerRef, Lease, NewTask, ScheduleSpec, SqliteDispatchStore, SqliteTaskStore, TaskKind,
    TaskOrigin, TaskSettlement, TaskStore, TaskStoreError,
};

const OWNER: &str = "local";
const DEFAULT_DURATION_MS: u64 = 2_500;
const DEFAULT_STALL_MS: u64 = 30_000;
const DEFAULT_THREADS: usize = 8;
const LOG_CAP: usize = 64;

struct Probe {
    last_start_ms: AtomicU64,
    last_finish_ms: AtomicU64,
    in_op: AtomicBool,
    op: Mutex<String>,
}

struct Shared {
    stop: AtomicBool,
    stalled: AtomicBool,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    completed: AtomicU64,
    errors: AtomicU64,
    first_error: Mutex<Option<String>>,
    seq: AtomicU64,
    origin: Instant,
    stall_ms: u64,
    log: Mutex<VecDeque<String>>,
    latest_id: Mutex<Option<String>>,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn elapsed_ms(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn timestamp(offset_seconds: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 7, 10, 12, 0, 0)
        .single()
        .unwrap()
        + TimeDelta::seconds(offset_seconds)
}

fn new_task(id: &str, offset_seconds: i64) -> NewTask {
    NewTask {
        id: id.to_string(),
        kind: TaskKind::Dispatch,
        origin: TaskOrigin::RestAsync,
        task_digest: "0123456789abcdef".to_string(),
        target_key: "test/model".to_string(),
        created_at: timestamp(offset_seconds),
    }
}

fn push_log(shared: &Shared, line: String) {
    let mut log = shared.log.lock().unwrap();
    if log.len() == LOG_CAP {
        log.pop_front();
    }
    log.push_back(line);
}

/// Count an error the hammer did not expect and keep the first one for the
/// failure message, so a real database or I/O fault never passes silently.
fn record_error(shared: &Shared, op: &str, error: &TaskStoreError) {
    shared.errors.fetch_add(1, Ordering::SeqCst);
    let line = format!("{op}: {} ({error})", error.as_str());
    push_log(shared, format!("error {line}"));
    shared.first_error.lock().unwrap().get_or_insert(line);
}

fn assert_no_unexpected_errors(shared: &Shared, hammer: &str) {
    assert_eq!(
        shared.errors.load(Ordering::SeqCst),
        0,
        "{hammer} encountered unexpected store errors; first: {}",
        shared
            .first_error
            .lock()
            .unwrap()
            .as_deref()
            .unwrap_or("<none>")
    );
}

fn dump_linux_tasks() -> String {
    let mut out = String::new();
    let Ok(dir) = fs::read_dir("/proc/self/task") else {
        return "no /proc/self/task\n".into();
    };
    for entry in dir.flatten() {
        let path = entry.path();
        let tid = entry.file_name();
        let comm = fs::read_to_string(path.join("comm")).unwrap_or_default();
        let wchan = fs::read_to_string(path.join("wchan")).unwrap_or_default();
        let mut state = String::new();
        if let Ok(status) = fs::read_to_string(path.join("status")) {
            for line in status.lines() {
                if line.starts_with("State:") || line.starts_with("Name:") {
                    state.push_str(line.trim());
                    state.push(' ');
                }
            }
        }
        let _ = writeln!(
            out,
            "tid={} comm={} wchan={} {}",
            tid.to_string_lossy(),
            comm.trim(),
            wchan.trim(),
            state.trim()
        );
    }
    out
}

fn record_stall(shared: &Shared, probes: &[Arc<Probe>], reason: &str) {
    shared.stalled.store(true, Ordering::SeqCst);
    shared.stop.store(true, Ordering::SeqCst);
    let now = elapsed_ms(shared.origin);
    eprintln!("HAMMER STALL: {reason} at {now}ms");
    eprintln!(
        "completed={} errors={} in_flight={} max_in_flight={}",
        shared.completed.load(Ordering::SeqCst),
        shared.errors.load(Ordering::SeqCst),
        shared.in_flight.load(Ordering::SeqCst),
        shared.max_in_flight.load(Ordering::SeqCst)
    );
    for (id, probe) in probes.iter().enumerate() {
        eprintln!(
            "worker {id}: last_start={} last_finish={} op={}",
            probe.last_start_ms.load(Ordering::SeqCst),
            probe.last_finish_ms.load(Ordering::SeqCst),
            probe.op.lock().unwrap()
        );
    }
    for line in shared.log.lock().unwrap().iter() {
        eprintln!("log {line}");
    }
    eprint!("{}", dump_linux_tasks());
}

fn run_op(shared: &Shared, probe: &Probe, worker: usize, name: &str, body: impl FnOnce()) {
    if shared.stalled.load(Ordering::SeqCst) {
        return;
    }
    let start = elapsed_ms(shared.origin);
    probe.last_start_ms.store(start, Ordering::SeqCst);
    probe.in_op.store(true, Ordering::SeqCst);
    *probe.op.lock().unwrap() = name.to_string();
    let in_flight = shared.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    shared.max_in_flight.fetch_max(in_flight, Ordering::SeqCst);
    push_log(
        shared,
        format!("{start} w{worker} start {name} in_flight={in_flight}"),
    );
    body();
    let finish = elapsed_ms(shared.origin);
    shared.in_flight.fetch_sub(1, Ordering::SeqCst);
    probe.last_finish_ms.store(finish, Ordering::SeqCst);
    probe.in_op.store(false, Ordering::SeqCst);
    shared.completed.fetch_add(1, Ordering::SeqCst);
    push_log(shared, format!("{finish} w{worker} end {name}"));
}

fn worker_loop(store: SqliteTaskStore, shared: Arc<Shared>, probe: Arc<Probe>, worker: usize) {
    while !shared.stop.load(Ordering::SeqCst) && !shared.stalled.load(Ordering::SeqCst) {
        match worker {
            0 => run_op(&shared, &probe, worker, "get", || {
                let id = shared.latest_id.lock().unwrap().clone();
                if let Some(id) = id
                    && let Err(error) = store.get(OWNER, &id)
                {
                    record_error(&shared, "get", &error);
                }
            }),
            1 => run_op(&shared, &probe, worker, "create_attach_settle", || {
                let seq = shared.seq.fetch_add(1, Ordering::SeqCst);
                let id = format!("task-{seq}");
                let created_at = i64::try_from(seq).unwrap_or(0);
                match store.create(OWNER, new_task(&id, created_at)) {
                    Ok(created) => {
                        *shared.latest_id.lock().unwrap() = Some(created.id.clone());
                        match store.attach_controller(
                            OWNER,
                            &created.id,
                            created.revision,
                            created.executor_epoch,
                            ControllerRef::InProcess {
                                instance_id: format!("server-{worker}"),
                            },
                            Some(Lease {
                                owner: format!("server-{worker}"),
                                expires_at: timestamp(created_at + 30),
                            }),
                            timestamp(created_at + 1),
                        ) {
                            Ok(running) => {
                                if let Err(error) = store.settle(
                                    OWNER,
                                    &running.id,
                                    running.revision,
                                    running.executor_epoch,
                                    TaskSettlement::Succeeded {
                                        ledger_run_id: Some(format!("run-{seq}")),
                                        persistence: None,
                                    },
                                    timestamp(created_at + 2),
                                ) {
                                    record_error(&shared, "settle", &error);
                                }
                            }
                            Err(error) => record_error(&shared, "attach_controller", &error),
                        }
                    }
                    Err(error) => record_error(&shared, "create", &error),
                }
            }),
            _ => {
                if worker.is_multiple_of(2) {
                    run_op(&shared, &probe, worker, "get", || {
                        let id = shared.latest_id.lock().unwrap().clone();
                        if let Some(id) = id
                            && let Err(error) = store.get(OWNER, &id)
                        {
                            record_error(&shared, "get", &error);
                        }
                    });
                } else {
                    run_op(&shared, &probe, worker, "create", || {
                        let seq = shared.seq.fetch_add(1, Ordering::SeqCst);
                        let id = format!("extra-{seq}");
                        match store.create(OWNER, new_task(&id, 0)) {
                            Ok(created) => *shared.latest_id.lock().unwrap() = Some(created.id),
                            Err(error) => record_error(&shared, "create", &error),
                        }
                    });
                }
            }
        }
    }
}

fn check_stall(shared: &Shared, probes: &[Arc<Probe>]) -> bool {
    let now = elapsed_ms(shared.origin);
    for (id, probe) in probes.iter().enumerate() {
        let start = probe.last_start_ms.load(Ordering::SeqCst);
        let in_op = probe.in_op.load(Ordering::SeqCst);
        if in_op && now.saturating_sub(start) >= shared.stall_ms {
            record_stall(
                shared,
                probes,
                &format!(
                    "worker {id} op {} ran {}ms (stall budget {}ms)",
                    probe.op.lock().unwrap(),
                    now.saturating_sub(start),
                    shared.stall_ms
                ),
            );
            return true;
        }
    }
    false
}

fn hammer(threads: usize, duration: Duration, stall: Duration) {
    let directory = common::private_tempdir();
    let store = SqliteTaskStore::open(directory.path().join("tasks.sqlite3")).unwrap();
    let seeded = store.create(OWNER, new_task("seed", 0)).unwrap();
    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        stalled: AtomicBool::new(false),
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        completed: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        first_error: Mutex::new(None),
        seq: AtomicU64::new(0),
        origin: Instant::now(),
        stall_ms: u64::try_from(stall.as_millis()).unwrap_or(u64::MAX),
        log: Mutex::new(VecDeque::new()),
        latest_id: Mutex::new(Some(seeded.id)),
    });
    let probes: Vec<Arc<Probe>> = (0..threads)
        .map(|_| {
            Arc::new(Probe {
                last_start_ms: AtomicU64::new(0),
                last_finish_ms: AtomicU64::new(0),
                in_op: AtomicBool::new(false),
                op: Mutex::new(String::from("idle")),
            })
        })
        .collect();
    let mut joins = Vec::with_capacity(threads);
    for (worker, probe) in probes.iter().enumerate() {
        let store = store.clone();
        let shared = Arc::clone(&shared);
        let probe = Arc::clone(probe);
        joins.push(thread::spawn(move || {
            worker_loop(store, shared, probe, worker);
        }));
    }
    let verbose = std::env::var("VYANE_STORE_HAMMER_VERBOSE").is_ok();
    let stop_at = Instant::now() + duration;
    loop {
        if check_stall(&shared, &probes) {
            break;
        }
        if Instant::now() >= stop_at {
            shared.stop.store(true, Ordering::SeqCst);
            break;
        }
        if verbose {
            eprintln!(
                "progress completed={} errors={} in_flight={} max={}",
                shared.completed.load(Ordering::SeqCst),
                shared.errors.load(Ordering::SeqCst),
                shared.in_flight.load(Ordering::SeqCst),
                shared.max_in_flight.load(Ordering::SeqCst)
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for join in joins {
            let _ = join.join();
        }
        let _ = tx.send(());
    });
    if rx.recv_timeout(stall).is_err() && !shared.stalled.load(Ordering::SeqCst) {
        record_stall(&shared, &probes, "workers did not exit after stop");
    }
    assert!(
        !shared.stalled.load(Ordering::SeqCst),
        "same-process task-store connections stalled past the 5s busy timeout"
    );
    let completed = shared.completed.load(Ordering::SeqCst);
    let max_in_flight = shared.max_in_flight.load(Ordering::SeqCst);
    assert!(completed > 0, "hammer completed no operations");
    assert!(
        max_in_flight >= 2,
        "hammer never overlapped two store operations (max_in_flight={max_in_flight})"
    );
    // Every task id is unique and owned by one worker, so no task operation
    // has a legitimate revision race here.
    assert_no_unexpected_errors(&shared, "task hammer");
}

#[test]
fn same_process_connections_do_not_stall_under_get_vs_settle_overlap() {
    let threads = env_usize("VYANE_STORE_HAMMER_THREADS", DEFAULT_THREADS).clamp(2, 16);
    let duration_ms = env_u64("VYANE_STORE_HAMMER_MS", DEFAULT_DURATION_MS);
    let stall_ms = env_u64("VYANE_STORE_HAMMER_STALL_MS", DEFAULT_STALL_MS);
    hammer(
        threads,
        Duration::from_millis(duration_ms),
        Duration::from_millis(stall_ms),
    );
}

/// A live lease held by another worker is the only way a valid claim loses.
fn is_expected_claim_contention(error: &TaskStoreError) -> bool {
    matches!(error, TaskStoreError::LeaseOwnerMismatch { .. })
}

/// Between claim and heartbeat another worker may expire or reclaim the
/// lease (owner mismatch), fence its epoch (conflict), or time may pass it.
fn is_expected_heartbeat_contention(error: &TaskStoreError) -> bool {
    matches!(
        error,
        TaskStoreError::LeaseOwnerMismatch { .. }
            | TaskStoreError::Conflict { .. }
            | TaskStoreError::LeaseAlreadyExpired { .. }
    )
}

/// Release accepts an expired lease, so only holder and epoch races remain.
fn is_expected_release_contention(error: &TaskStoreError) -> bool {
    matches!(
        error,
        TaskStoreError::LeaseOwnerMismatch { .. } | TaskStoreError::Conflict { .. }
    )
}

fn dispatch_worker_loop(
    store: SqliteDispatchStore,
    aliased_path: PathBuf,
    shared: Arc<Shared>,
    probe: Arc<Probe>,
    worker: usize,
) {
    let ttl = TimeDelta::seconds(30);
    while !shared.stop.load(Ordering::SeqCst) && !shared.stalled.load(Ordering::SeqCst) {
        match worker {
            0 => run_op(&shared, &probe, worker, "reopen_and_get_lease", || {
                match SqliteDispatchStore::open(&aliased_path) {
                    Ok(reopened) => {
                        if let Err(error) = reopened.get_lease(OWNER, "shared-lease") {
                            record_error(&shared, "get_lease", &error);
                        }
                    }
                    Err(error) => record_error(&shared, "open", &error),
                }
            }),
            1 => run_op(&shared, &probe, worker, "claim_heartbeat_release", || {
                let seq = shared.seq.fetch_add(1, Ordering::SeqCst);
                let base = i64::try_from(seq % 10_000).unwrap_or(0) * 40;
                let holder = format!("worker-{worker}");
                match store.claim(OWNER, "shared-lease", &holder, ttl, timestamp(base)) {
                    Ok(lease) => {
                        if let Err(error) = store.heartbeat(
                            OWNER,
                            "shared-lease",
                            &holder,
                            lease.lease_epoch,
                            ttl,
                            timestamp(base + 5),
                        ) && !is_expected_heartbeat_contention(&error)
                        {
                            record_error(&shared, "heartbeat", &error);
                        }
                        if let Err(error) = store.release(
                            OWNER,
                            "shared-lease",
                            &holder,
                            lease.lease_epoch,
                            timestamp(base + 10),
                        ) && !is_expected_release_contention(&error)
                        {
                            record_error(&shared, "release", &error);
                        }
                    }
                    Err(error) if is_expected_claim_contention(&error) => {}
                    Err(error) => record_error(&shared, "claim", &error),
                }
            }),
            _ if worker.is_multiple_of(2) => {
                run_op(&shared, &probe, worker, "read_lease_and_due", || {
                    if let Err(error) = store.get_lease(OWNER, "shared-lease") {
                        record_error(&shared, "get_lease", &error);
                    }
                    if let Err(error) = store.due_schedules(OWNER, timestamp(60), 10) {
                        record_error(&shared, "due_schedules", &error);
                    }
                });
            }
            _ => run_op(&shared, &probe, worker, "contend_claim_and_expire", || {
                let seq = shared.seq.fetch_add(1, Ordering::SeqCst);
                let base = i64::try_from(seq % 10_000).unwrap_or(0) * 40;
                let holder = format!("worker-{worker}");
                if let Err(error) =
                    store.claim(OWNER, "shared-lease", &holder, ttl, timestamp(base + 31))
                    && !is_expected_claim_contention(&error)
                {
                    record_error(&shared, "claim", &error);
                }
                if let Err(error) = store.expire_stale_leases(OWNER, timestamp(base + 35)) {
                    record_error(&shared, "expire_stale_leases", &error);
                }
            }),
        }
    }
}

fn hammer_dispatch(threads: usize, duration: Duration, stall: Duration) {
    let directory = common::private_tempdir();
    let direct_path = directory.path().join("dispatch.sqlite3");
    let aliased_path = directory.path().join(".").join("dispatch.sqlite3");
    let store = SqliteDispatchStore::open(&direct_path).unwrap();
    store
        .create_schedule(
            OWNER,
            ScheduleSpec::new("tick", 60, timestamp(0)),
            timestamp(0),
        )
        .unwrap();

    let shared = Arc::new(Shared {
        stop: AtomicBool::new(false),
        stalled: AtomicBool::new(false),
        in_flight: AtomicUsize::new(0),
        max_in_flight: AtomicUsize::new(0),
        completed: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        first_error: Mutex::new(None),
        seq: AtomicU64::new(0),
        origin: Instant::now(),
        stall_ms: u64::try_from(stall.as_millis()).unwrap_or(u64::MAX),
        log: Mutex::new(VecDeque::new()),
        latest_id: Mutex::new(None),
    });
    let probes: Vec<Arc<Probe>> = (0..threads)
        .map(|_| {
            Arc::new(Probe {
                last_start_ms: AtomicU64::new(0),
                last_finish_ms: AtomicU64::new(0),
                in_op: AtomicBool::new(false),
                op: Mutex::new(String::from("idle")),
            })
        })
        .collect();
    let mut joins = Vec::with_capacity(threads);
    for (worker, probe) in probes.iter().enumerate() {
        let store = store.clone();
        let aliased = aliased_path.clone();
        let shared = Arc::clone(&shared);
        let probe = Arc::clone(probe);
        joins.push(thread::spawn(move || {
            dispatch_worker_loop(store, aliased, shared, probe, worker);
        }));
    }
    let stop_at = Instant::now() + duration;
    loop {
        if check_stall(&shared, &probes) {
            break;
        }
        if Instant::now() >= stop_at {
            shared.stop.store(true, Ordering::SeqCst);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for join in joins {
            let _ = join.join();
        }
        let _ = tx.send(());
    });
    if rx.recv_timeout(stall).is_err() && !shared.stalled.load(Ordering::SeqCst) {
        record_stall(&shared, &probes, "dispatch workers did not exit after stop");
    }
    assert!(
        !shared.stalled.load(Ordering::SeqCst),
        "same-process dispatch-store connections stalled past the 5s busy timeout"
    );
    // SQLite busy/locked errors are deliberately not accepted: the per-file
    // process mutex must keep same-process connections from colliding.
    assert_no_unexpected_errors(&shared, "dispatch hammer");
    let completed = shared.completed.load(Ordering::SeqCst);
    let max_in_flight = shared.max_in_flight.load(Ordering::SeqCst);
    assert!(completed > 0, "dispatch hammer completed no operations");
    assert!(
        max_in_flight >= 2,
        "dispatch hammer never overlapped two store operations (max_in_flight={max_in_flight})"
    );
}

#[test]
fn same_process_dispatch_connections_do_not_stall_under_open_claim_and_read_overlap() {
    let threads = env_usize("VYANE_STORE_HAMMER_THREADS", DEFAULT_THREADS).clamp(2, 16);
    let duration_ms = env_u64("VYANE_STORE_HAMMER_MS", DEFAULT_DURATION_MS);
    let stall_ms = env_u64("VYANE_STORE_HAMMER_STALL_MS", DEFAULT_STALL_MS);
    hammer_dispatch(
        threads,
        Duration::from_millis(duration_ms),
        Duration::from_millis(stall_ms),
    );
}
