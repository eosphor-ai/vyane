use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use criterion::{Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use vyane_goal::{GoalStore as _, NewGoal, SqliteGoalStore};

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

fn new_goal(index: u64) -> NewGoal {
    let mut goal = NewGoal::new(format!("benchmark goal {index}"), Utc::now());
    goal.id = Some(format!("goal-{index:06}"));
    goal
}

fn seed_goal_database(path: &Path, count: usize) {
    let store = SqliteGoalStore::open(path).expect("initialize goal database");
    for index in 0..count {
        store
            .create(
                OWNER,
                new_goal(u64::try_from(index).expect("index fits u64")),
            )
            .expect("seed goal");
    }
    let sample = store
        .get(OWNER, "goal-000500")
        .expect("verify point read")
        .expect("seeded goal-000500 must exist");
    assert_eq!(sample.id, "goal-000500");
}

fn bench_goal_store(c: &mut Criterion) {
    let dir = private_tempdir();
    let db_path = dir.path().join("goals.sqlite3");
    seed_goal_database(&db_path, SEED_COUNT);

    let mut group = c.benchmark_group("goal_store");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    {
        let store = SqliteGoalStore::open(&db_path).expect("open store for point_read");
        group.bench_function("point_read", |b| {
            b.iter(|| {
                let record = store
                    .get(OWNER, black_box("goal-000500"))
                    .expect("point read")
                    .expect("goal must exist");
                black_box(record)
            });
        });
    }

    group.bench_function("open_and_read_1000", |b| {
        b.iter(|| {
            let store = SqliteGoalStore::open(black_box(&db_path)).expect("open goal store");
            let record = store
                .get(OWNER, black_box("goal-000500"))
                .expect("read after open")
                .expect("goal must exist");
            black_box(record)
        });
    });

    {
        let store = SqliteGoalStore::open(&db_path).expect("open store for create");
        let next = AtomicU64::new(1_000_000);
        group.bench_function("create", |b| {
            b.iter(|| {
                let goal = new_goal(next.fetch_add(1, Ordering::Relaxed));
                let created = store.create(OWNER, black_box(goal)).expect("create goal");
                black_box(created)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_goal_store);
criterion_main!(benches);
