//! Per-call cost of the ledger paths a dispatch or front-end touches.
//!
//! Every benchmark reuses one tempdir and one store value across iterations,
//! the way a long-lived `vyane serve`/`vyane mcp` process does. Run with
//! `cargo bench -p vyane-ledger --bench hot_paths`.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::hint::black_box;
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use vyane_core::{
    AdapterTransport, ChatMessage, Ledger as _, ModelId, Protocol, ProviderId, RunQuery, RunRecord,
    RunStatus, Sandbox, SessionRecord, SessionStore as _, Target,
};
use vyane_ledger::{
    AuditEntry, EventCategory, EventDurability, EventLog, EventSource, FsSessionStore, JsonlLedger,
    NewEvent, count_recent, log_dispatch,
};

fn target() -> Target {
    Target {
        provider: ProviderId::new("openai"),
        protocol: Protocol::OpenaiChat,
        harness: None,
        model: ModelId::new("gpt-4o-mini"),
    }
}

fn run_record(index: usize) -> RunRecord {
    let now = Utc::now();
    RunRecord {
        run_id: format!("run-{index:08}"),
        owner: "local".into(),
        started_at: now,
        finished_at: now + TimeDelta::milliseconds(250),
        task_digest: format!("{index:016x}0123456789abcdef"),
        task_preview: Some("benchmark task preview".into()),
        workdir: None,
        sandbox: Sandbox::ReadOnly,
        target: target(),
        transport: AdapterTransport::DirectHttp,
        attempts: Vec::new(),
        status: RunStatus::Success,
        usage: None,
        cost_usd: None,
        session_id: None,
        output_chars: Some(42),
        error: None,
        effective_model: None,
        labels: BTreeMap::new(),
    }
}

fn audit_entry(timestamp: String) -> AuditEntry {
    AuditEntry {
        timestamp,
        provider: "openai".into(),
        status: "success".into(),
        duration_seconds: 0.25,
        profile: "default".into(),
        sandbox: "read-only".into(),
        model: "gpt-4o-mini".into(),
        owner_user_id: "local".into(),
        ..AuditEntry::default()
    }
}

/// Seed `rows` dispatch audit rows spread over the last `span_hours`.
fn seed_audit(path: &Path, rows: usize, span_hours: i64) {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open audit seed file");
    let now = Utc::now();
    let span_ms = span_hours * 3_600_000;
    let step = span_ms / i64::try_from(rows.max(1)).expect("rows fit i64");
    let mut buffer = Vec::with_capacity(rows * 320);
    for index in 0..rows {
        let age = span_ms - step * i64::try_from(index).expect("index fits i64");
        let entry = audit_entry((now - TimeDelta::milliseconds(age)).to_rfc3339());
        serde_json::to_writer(&mut buffer, &entry).expect("serialize audit row");
        buffer.push(b'\n');
    }
    file.write_all(&buffer).expect("write audit seed");
}

/// Hour and day counts for one owner, as rate-limit admission reads them.
fn admission_counts(audit: &Path, now: chrono::DateTime<Utc>) -> (usize, usize) {
    let counts = vyane_ledger::count_recent_windows(audit, now, &[1.0, 24.0], Some("local"));
    (counts[0], counts[1])
}

fn session_record(index: usize) -> SessionRecord {
    let now = Utc::now();
    SessionRecord {
        session_id: "bench-session".into(),
        owner: "local".into(),
        target: target(),
        native_session_id: None,
        transcript: vec![
            ChatMessage::user(format!("question {index}")),
            ChatMessage::assistant("answer"),
        ],
        created_at: now,
        updated_at: now,
        run_count: u64::try_from(index).unwrap_or(u64::MAX),
    }
}

fn new_event(index: usize) -> NewEvent {
    let mut event = NewEvent::new(
        "local",
        EventCategory::Lifecycle,
        "bench.event",
        EventSource::Kernel,
    );
    event.event_id = format!("bench-{index}");
    event
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime")
}

fn bench_appends(c: &mut Criterion) {
    let rt = runtime();
    let mut group = c.benchmark_group("ledger_hot_paths");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(4));
    group.sample_size(30);

    {
        let dir = TempDir::new().expect("tempdir");
        let ledger = JsonlLedger::new(dir.path().join("ledger.jsonl"));
        let mut index = 0usize;
        group.bench_function("run_ledger_append", |b| {
            b.iter(|| {
                index += 1;
                rt.block_on(ledger.append(&run_record(index)))
                    .expect("append run record");
            });
        });
    }

    for (name, durability) in [
        ("event_append_buffered", EventDurability::Buffered),
        ("event_append_durable", EventDurability::Durable),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let log = EventLog::new(dir.path().join("events"));
        let mut index = 0usize;
        group.bench_function(name, |b| {
            b.iter(|| {
                index += 1;
                rt.block_on(log.append("dispatch", new_event(index), durability))
                    .expect("append event");
            });
        });
    }

    {
        let dir = TempDir::new().expect("tempdir");
        let audit = dir.path().join("audit.jsonl");
        group.bench_function("audit_log_dispatch", |b| {
            b.iter(|| {
                log_dispatch(&audit, &audit_entry(Utc::now().to_rfc3339()))
                    .expect("append audit row");
            });
        });
    }

    {
        let dir = TempDir::new().expect("tempdir");
        let store = FsSessionStore::new(dir.path().join("sessions"));
        let mut index = 0usize;
        rt.block_on(store.save("local", &session_record(0)))
            .expect("seed session");
        group.bench_function("session_save", |b| {
            b.iter(|| {
                index += 1;
                rt.block_on(store.save("local", &session_record(index)))
                    .expect("save session");
            });
        });
        group.bench_function("session_load", |b| {
            b.iter(|| {
                black_box(
                    rt.block_on(store.load("local", "bench-session"))
                        .expect("load session"),
                )
            });
        });
    }

    group.finish();
}

fn bench_reads(c: &mut Criterion) {
    let rt = runtime();
    let mut group = c.benchmark_group("ledger_reads");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(4));
    group.sample_size(20);

    {
        let dir = TempDir::new().expect("tempdir");
        let ledger = JsonlLedger::new(dir.path().join("ledger.jsonl"));
        for index in 0..2_000 {
            rt.block_on(ledger.append(&run_record(index)))
                .expect("seed ledger");
        }
        group.bench_function("history_last_20_of_2k", |b| {
            b.iter(|| {
                black_box(
                    rt.block_on(ledger.query(RunQuery {
                        owner: Some("local".into()),
                        limit: Some(20),
                        ..Default::default()
                    }))
                    .expect("query"),
                )
            });
        });
    }

    // Rate-limit admission counts the last hour and the last day on every
    // dispatch when a policy sets call limits. 20k rows over 30 days is a
    // modest month of dispatches.
    {
        let dir = TempDir::new().expect("tempdir");
        let audit = dir.path().join("audit.jsonl");
        seed_audit(&audit, 20_000, 24 * 30);
        let now = Utc::now();
        assert!(count_recent(&audit, now, 24.0, Some("local")) > 0);
        group.bench_function("audit_count_recent_day_20k_rows", |b| {
            b.iter(|| black_box(count_recent(&audit, now, 24.0, Some("local"))));
        });
        // What dispatch admission needs when a policy sets both limits.
        group.bench_function("audit_admission_hour_and_day_20k_rows", |b| {
            b.iter(|| black_box(admission_counts(&audit, now)));
        });
    }

    group.finish();
}

fn bench_floor(c: &mut Criterion) {
    // Platform floor: one open+close of an existing file in the same kind of
    // directory. Shows how much of each append is file-open cost.
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("floor.bin");
    std::fs::write(&path, b"x").expect("seed floor file");
    let mut group = c.benchmark_group("platform_floor");
    group.sample_size(30);
    group.bench_function("open_close_existing_file", |b| {
        b.iter_batched(
            || (),
            |()| {
                let file = OpenOptions::new()
                    .read(true)
                    .append(true)
                    .open(&path)
                    .expect("open floor file");
                drop(black_box(file));
            },
            BatchSize::SmallInput,
        );
    });
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .open(&path)
        .expect("open floor file");
    group.bench_function("write_sync_data_64b", |b| {
        b.iter(|| {
            file.write_all(&[b'x'; 64]).expect("write");
            file.sync_data().expect("sync");
        });
    });
    group.finish();
}

criterion_group!(benches, bench_appends, bench_reads, bench_floor);
criterion_main!(benches);
