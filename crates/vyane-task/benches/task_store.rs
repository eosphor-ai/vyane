use std::hint::black_box;
use std::path::Path;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use rusqlite::{Connection, params};
use tempfile::TempDir;
use vyane_task::{SqliteTaskStore, TaskStore as _};

const OWNER: &str = "local";
const SEED_COUNT: usize = 1_000;
const BASE_TS_MS: i64 = 1_781_640_000_000;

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

fn seed_task_database(path: &Path, count: usize) {
    // Initialize the authoritative v3 schema via SqliteTaskStore::open first.
    let store = SqliteTaskStore::open(path).expect("initialize task database schema");
    drop(store);

    let mut conn = Connection::open(path).expect("open sqlite connection for benchmark seeding");
    conn.pragma_update(None, "foreign_keys", "ON")
        .expect("enable foreign keys");
    conn.pragma_update(None, "synchronous", "OFF")
        .expect("speed up benchmark fixture seeding");

    let tx = conn.transaction().expect("begin seeding transaction");
    {
        let mut insert_task = tx
            .prepare(
                "INSERT INTO tasks (\
                    id, record_schema, owner, kind, origin, state, task_digest, target_key, \
                    created_at_ms, started_at_ms, updated_at_ms, finished_at_ms, revision, \
                    executor_epoch, controller_kind, controller_instance_id, controller_pid, \
                    controller_pgid, controller_started_at_ms, controller_birth_fingerprint, \
                    lease_owner, lease_expires_at_ms, ledger_run_id, failure_code\
                 ) VALUES (\
                    ?1, 1, ?2, 'dispatch', 'rest_async', 'succeeded', ?3, 'test/model', \
                    ?4, ?5, ?6, ?6, 2, 1, 'in_process', 'bench-server', NULL, NULL, NULL, NULL, \
                    NULL, NULL, ?7, NULL\
                 )",
            )
            .expect("prepare task insert");
        let mut insert_event = tx
            .prepare(
                "INSERT INTO task_events (\
                    owner, task_id, revision, occurred_at_ms, kind, from_state, to_state, \
                    actor_instance, executor_epoch\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .expect("prepare event insert");
        let mut insert_persistence = tx
            .prepare(
                "INSERT INTO task_dispatch_persistence (\
                    owner, task_id, ledger_state, ledger_kind, session_state, session_kind\
                 ) VALUES (?1, ?2, 'saved', NULL, 'not_requested', NULL)",
            )
            .expect("prepare persistence insert");

        for i in 0..count {
            let id = format!("task-{i:04}");
            let digest = format!("{i:016x}");
            let run_id = format!("run-{i:04}");
            let created_ms = BASE_TS_MS + i64::try_from(i).expect("index fits i64") * 1_000;
            let started_ms = created_ms + 100;
            let finished_ms = created_ms + 500;

            insert_task
                .execute(params![
                    id,
                    OWNER,
                    digest,
                    created_ms,
                    started_ms,
                    finished_ms,
                    run_id
                ])
                .expect("insert benchmark task");

            insert_event
                .execute(params![
                    OWNER,
                    id,
                    0_i64,
                    created_ms,
                    "created",
                    Option::<&str>::None,
                    "queued",
                    Option::<&str>::None,
                    0_i64
                ])
                .expect("insert created event");
            insert_event
                .execute(params![
                    OWNER,
                    id,
                    1_i64,
                    started_ms,
                    "controller_attached",
                    Some("queued"),
                    "running",
                    Some("in_process:bench-server"),
                    1_i64
                ])
                .expect("insert attached event");
            insert_event
                .execute(params![
                    OWNER,
                    id,
                    2_i64,
                    finished_ms,
                    "settled",
                    Some("running"),
                    "succeeded",
                    Some("in_process:bench-server"),
                    1_i64
                ])
                .expect("insert settled event");

            insert_persistence
                .execute(params![OWNER, id])
                .expect("insert persistence");
        }
    }
    tx.commit().expect("commit benchmark seed");
    drop(conn);

    // Sanity-check that the seeded database passes full SqliteTaskStore validation.
    let verify = SqliteTaskStore::open(path).expect("verify seeded task store");
    let sample = verify
        .get(OWNER, "task-0500")
        .expect("verify point read")
        .expect("seeded task-0500 must exist");
    assert_eq!(sample.id, "task-0500");
    assert!(sample.persistence.is_some());
    assert_eq!(
        verify
            .events(OWNER, "task-0500")
            .expect("verify events")
            .len(),
        3
    );
}

fn bench_task_store(c: &mut Criterion) {
    let dir = private_tempdir();
    let db_path = dir.path().join("tasks.sqlite3");
    seed_task_database(&db_path, SEED_COUNT);

    let mut group = c.benchmark_group("task_store");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    {
        let store = SqliteTaskStore::open(&db_path).expect("open store for point_read");
        group.bench_function("point_read", |b| {
            b.iter(|| {
                let record = store
                    .get(OWNER, black_box("task-0500"))
                    .expect("point read")
                    .expect("task must exist");
                black_box(record)
            });
        });
    }

    group.bench_function("open_and_read_1000", |b| {
        b.iter(|| {
            let store = SqliteTaskStore::open(black_box(&db_path)).expect("open task store");
            let record = store
                .get(OWNER, black_box("task-0500"))
                .expect("read after open")
                .expect("task must exist");
            black_box(record)
        });
    });

    {
        let _resident_guard =
            SqliteTaskStore::open(&db_path).expect("hold resident handle for warm open bench");
        group.bench_function("warm_open_and_read_1000", |b| {
            b.iter(|| {
                let store =
                    SqliteTaskStore::open(black_box(&db_path)).expect("warm open task store");
                let record = store
                    .get(OWNER, black_box("task-0500"))
                    .expect("read after warm open")
                    .expect("task must exist");
                black_box(record)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_task_store);
criterion_main!(benches);
