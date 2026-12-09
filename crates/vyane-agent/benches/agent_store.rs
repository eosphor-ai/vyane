use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use criterion::{Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use vyane_agent::{
    AgentStore as _, ExecutionBackend, NewAgentRun, NewWorker, RunMode, SqliteAgentStore,
};

const OWNER: &str = "local";
const SEED_COUNT: usize = 1_000;

fn private_tempdir() -> TempDir {
    let dir = tempfile::tempdir().expect("create benchmark tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restrict unix benchmark tempdir");
    }
    #[cfg(windows)]
    {
        vyane_core::securefile::make_private(
            dir.path(),
            Some(vyane_core::securefile::PRIVATE_DIR_MODE),
        )
        .expect("restrict windows benchmark tempdir");
    }
    dir
}

fn digest(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

fn new_root(index: u64) -> (NewWorker, NewAgentRun) {
    let worker_id = format!("worker-{index:06}");
    let run_id = format!("run-{index:06}");
    let worker = NewWorker {
        id: worker_id.clone(),
        logical_session_id: None,
    };
    let run = NewAgentRun {
        id: run_id.clone(),
        worker_id,
        task_id: Some(format!("task-{index:06}")),
        trace_id: Some(format!("trace-{index:06}")),
        parent_run_id: None,
        execution_backend: ExecutionBackend::NativeInProcess,
        mode: RunMode::Autonomous,
        target_key: "bench/default".into(),
        prompt_digest: digest('a'),
        policy_digest: digest('b'),
        available_at: Utc::now(),
        timeout_seconds: 600,
        max_resume_attempts: 2,
    };
    (worker, run)
}

fn seed_agent_database(path: &Path, count: usize) {
    let store = SqliteAgentStore::open(path).expect("initialize agent database");
    for index in 0..count {
        let (worker, run) = new_root(u64::try_from(index).expect("index fits u64"));
        store
            .create_root(OWNER, &worker, &run)
            .expect("seed root worker and run");
    }
    let sample = store
        .get_run(OWNER, "run-000500")
        .expect("verify point read")
        .expect("seeded run-000500 must exist");
    assert_eq!(sample.id, "run-000500");
}

fn bench_agent_store(c: &mut Criterion) {
    let dir = private_tempdir();
    let db_path = dir.path().join("agent.sqlite3");
    seed_agent_database(&db_path, SEED_COUNT);

    let mut group = c.benchmark_group("agent_store");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    {
        let store = SqliteAgentStore::open(&db_path).expect("open store for point_read");
        group.bench_function("point_read", |b| {
            b.iter(|| {
                let record = store
                    .get_run(OWNER, black_box("run-000500"))
                    .expect("point read")
                    .expect("run must exist");
                black_box(record)
            });
        });
    }

    group.bench_function("open_and_read_1000", |b| {
        b.iter(|| {
            let store = SqliteAgentStore::open(black_box(&db_path)).expect("open agent store");
            let record = store
                .get_run(OWNER, black_box("run-000500"))
                .expect("read after open")
                .expect("run must exist");
            black_box(record)
        });
    });

    {
        let store = SqliteAgentStore::open(&db_path).expect("open store for create_root");
        let next = AtomicU64::new(1_000_000);
        group.bench_function("create_root", |b| {
            b.iter(|| {
                let (worker, run) = new_root(next.fetch_add(1, Ordering::Relaxed));
                let created = store
                    .create_root(OWNER, black_box(&worker), black_box(&run))
                    .expect("create root");
                black_box(created)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_agent_store);
criterion_main!(benches);
