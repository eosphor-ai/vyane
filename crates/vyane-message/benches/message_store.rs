use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use vyane_message::{
    EndpointKind, EndpointRef, IdempotencyKey, MessageDirection, MessageStore as _, NewDelivery,
    NewMessage, SqliteMessageStore,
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

fn new_message(index: u64) -> NewMessage {
    NewMessage {
        conversation_id: format!("conversation-{}", index % 16),
        session_id: Some("session-1".into()),
        direction: MessageDirection::Internal,
        kind: "message".into(),
        sender: EndpointRef {
            kind: EndpointKind::Agent,
            id: "sender".into(),
        },
        body: format!("benchmark body {index}"),
        payload: serde_json::json!({"index": index}),
        reply_to: None,
        trace_id: Some("trace-1".into()),
        correlation_id: Some("correlation-1".into()),
        idempotency: IdempotencyKey {
            producer: "bench".into(),
            key: format!("key-{index:06}"),
        },
        deliveries: vec![NewDelivery {
            route: "worker".into(),
            target: EndpointRef {
                kind: EndpointKind::Worker,
                id: "worker-1".into(),
            },
            available_at: None,
            expires_at: None,
            max_attempts: 3,
        }],
    }
}

fn seed_message_database(path: &Path, count: usize) -> String {
    let store = SqliteMessageStore::open(path).expect("initialize message database");
    let mut sample_id = String::new();
    for index in 0..count {
        let outcome = store
            .enqueue(
                OWNER,
                &new_message(u64::try_from(index).expect("index fits u64")),
            )
            .expect("seed message");
        if index == count / 2 {
            sample_id = outcome.bundle.message.id;
        }
    }
    let sample = store
        .get(OWNER, &sample_id)
        .expect("verify point read")
        .expect("seeded sample message must exist");
    assert_eq!(sample.message.id, sample_id);
    sample_id
}

fn bench_message_store(c: &mut Criterion) {
    let dir = private_tempdir();
    let db_path = dir.path().join("messages.sqlite3");
    let sample_id = seed_message_database(&db_path, SEED_COUNT);

    let mut group = c.benchmark_group("message_store");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    {
        let store = SqliteMessageStore::open(&db_path).expect("open store for point_read");
        group.bench_function("point_read", |b| {
            b.iter(|| {
                let record = store
                    .get(OWNER, black_box(&sample_id))
                    .expect("point read")
                    .expect("message must exist");
                black_box(record)
            });
        });
    }

    group.bench_function("open_and_read_1000", |b| {
        b.iter(|| {
            let store = SqliteMessageStore::open(black_box(&db_path)).expect("open message store");
            let record = store
                .get(OWNER, black_box(&sample_id))
                .expect("read after open")
                .expect("message must exist");
            black_box(record)
        });
    });

    {
        let store = SqliteMessageStore::open(&db_path).expect("open store for enqueue");
        let next = AtomicU64::new(1_000_000);
        group.bench_function("enqueue", |b| {
            b.iter(|| {
                let message = new_message(next.fetch_add(1, Ordering::Relaxed));
                let outcome = store
                    .enqueue(OWNER, black_box(&message))
                    .expect("enqueue message");
                black_box(outcome)
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_message_store);
criterion_main!(benches);
