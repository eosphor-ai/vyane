use std::collections::BTreeMap;
use std::fs::File;
use std::hint::black_box;
use std::io::{BufWriter, Write as _};
use std::path::Path;
use std::time::Duration;

use chrono::{TimeDelta, TimeZone as _, Utc};
use criterion::{Criterion, criterion_group, criterion_main};
use tempfile::TempDir;
use vyane_core::{
    AdapterTransport, Attempt, AttemptOutcome, Ledger as _, ModelId, Protocol, ProviderId,
    RunQuery, RunRecord, RunStatus, Sandbox, Target, Usage,
};
use vyane_ledger::JsonlLedger;

const TARGET_BYTES: usize = 20 * 1024 * 1024;

fn seed_large_ledger(path: &Path, target_bytes: usize) -> usize {
    let base = Utc
        .with_ymd_and_hms(2026, 7, 10, 12, 0, 0)
        .single()
        .expect("valid base timestamp");
    let file = File::create(path).expect("create benchmark ledger file");
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut written = 0usize;
    let mut count = 0usize;

    while written < target_bytes {
        let started_at = base + TimeDelta::milliseconds(i64::try_from(count).expect("fits i64"));
        let finished_at = started_at + TimeDelta::milliseconds(250);
        let target = Target {
            provider: ProviderId::new("openai"),
            protocol: Protocol::OpenaiChat,
            harness: None,
            model: ModelId::new("gpt-4o-mini"),
        };
        let record = RunRecord {
            run_id: format!("run-{count:06}"),
            owner: "local".into(),
            started_at,
            finished_at,
            task_digest: format!("{count:016x}0123456789abcdef"),
            task_preview: Some(format!(
                "benchmark task preview payload #{count} with realistic metadata"
            )),
            workdir: None,
            sandbox: Sandbox::ReadOnly,
            target: target.clone(),
            transport: AdapterTransport::DirectHttp,
            attempts: vec![Attempt {
                target,
                transport: AdapterTransport::DirectHttp,
                started_at,
                duration_ms: 250,
                outcome: AttemptOutcome::Ok,
            }],
            status: RunStatus::Success,
            usage: Some(Usage {
                input_tokens: 1_200,
                output_tokens: 450,
                ..Default::default()
            }),
            cost_usd: Some(0.0012),
            session_id: None,
            output_chars: Some(1_800),
            error: None,
            effective_model: None,
            labels: BTreeMap::new(),
        };
        let mut line = serde_json::to_vec(&record).expect("serialize benchmark record");
        line.push(b'\n');
        writer.write_all(&line).expect("write benchmark line");
        written += line.len();
        count += 1;
    }
    writer.flush().expect("flush benchmark ledger");
    count
}

fn bench_ledger(c: &mut Criterion) {
    let dir = TempDir::new().expect("create benchmark tempdir");
    let path = dir.path().join("ledger-20mb.jsonl");
    let total_records = seed_large_ledger(&path, TARGET_BYTES);
    let ledger = JsonlLedger::new(&path);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    // Verify correctness before timing.
    let check = rt
        .block_on(ledger.query(RunQuery {
            limit: Some(100),
            ..Default::default()
        }))
        .expect("verify read_last_100");
    assert_eq!(check.len(), 100);
    assert_eq!(check[0].run_id, format!("run-{:06}", total_records - 1));
    assert_eq!(check[99].run_id, format!("run-{:06}", total_records - 100));
    assert_eq!(ledger.skipped_lines(), 0);

    let mut group = c.benchmark_group("ledger");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.sample_size(30);

    group.bench_function("read_last_100", |b| {
        b.iter(|| {
            let records = rt
                .block_on(ledger.query(black_box(RunQuery {
                    limit: Some(100),
                    ..Default::default()
                })))
                .expect("query last 100");
            black_box(records)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_ledger);
criterion_main!(benches);
