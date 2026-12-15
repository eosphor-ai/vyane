//! Fixed per-dispatch cost of the service around a scripted model endpoint.
//!
//! A loopback HTTP/1.1 fixture answers every chat completion at once, so the
//! measured time is what one dispatch costs besides the model: config-based
//! target resolution, protocol client construction, the HTTP exchange, the
//! run ledger append, and the durable terminal event. Run with
//! `cargo bench -p vyane-service --bench dispatch`.

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use vyane_core::{CancellationToken, Sandbox};
use vyane_service::{DispatchParams, StoragePaths, VyaneService, load_config};

const REPLY: &str = r#"{"id":"fixture","object":"chat.completion","model":"chat-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

/// Serve keep-alive HTTP/1.1 chat completions; count accepted connections.
async fn serve(listener: tokio::net::TcpListener, accepted: Arc<AtomicUsize>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        accepted.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let mut buffer = vec![0_u8; 16 * 1024];
            let mut pending = Vec::new();
            loop {
                let Ok(read) = socket.read(&mut buffer).await else {
                    return;
                };
                if read == 0 {
                    return;
                }
                pending.extend_from_slice(&buffer[..read]);
                while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if pending.len() < end + 4 + length {
                        break;
                    }
                    pending.drain(..end + 4 + length);
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{REPLY}",
                        REPLY.len()
                    );
                    if socket.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            }
        });
    }
}

fn bench_dispatch(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");
    let accepted = Arc::new(AtomicUsize::new(0));
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind fixture");
    let port = listener.local_addr().expect("fixture address").port();
    rt.spawn(serve(listener, Arc::clone(&accepted)));

    let dir = tempfile::TempDir::new().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[providers.fixture]\nbase_url = \"http://127.0.0.1:{port}/v1\"\nauth_style = \"bearer\"\nprotocol = \"openai_chat\"\ndefault_model = \"chat-model\"\n[profiles.fixture_chat]\nprovider = \"fixture\"\nharness = \"none\"\nmodel = \"chat-model\"\n"
        ),
    )
    .expect("write fixture config");
    let loaded = load_config(Some(&config)).expect("load fixture config");
    let service = VyaneService::from_loaded_with_paths(
        loaded,
        StoragePaths::from_data_dir(dir.path().join("data")),
    )
    .expect("build service");
    let params = || DispatchParams {
        task: "hello".into(),
        target: "fixture_chat".into(),
        harness: None,
        model: None,
        workdir: None,
        sandbox: Some(Sandbox::ReadOnly),
        session: None,
        system: None,
        timeout_secs: None,
        labels: Vec::new(),
        effort: None,
    };
    let first = rt
        .block_on(service.dispatch(params(), CancellationToken::new()))
        .expect("fixture dispatch");
    assert_eq!(first.output.as_deref(), Some("ok"));

    let mut group = c.benchmark_group("service_dispatch");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(5));
    group.sample_size(40);
    let before = accepted.load(Ordering::Relaxed);
    group.bench_function("fixture_http_dispatch", |b| {
        b.iter(|| {
            black_box(
                rt.block_on(service.dispatch(params(), CancellationToken::new()))
                    .expect("fixture dispatch"),
            )
        });
    });
    group.finish();
    eprintln!(
        "fixture connections opened during the measurement: {}",
        accepted.load(Ordering::Relaxed) - before
    );
}

criterion_group!(benches, bench_dispatch);
criterion_main!(benches);
