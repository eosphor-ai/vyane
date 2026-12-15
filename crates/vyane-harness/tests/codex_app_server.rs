//! End-to-end tests for `CodexAppServerHarness` against a fake stdio
//! JSON-RPC server.
//!
//! This target disables the default libtest runner in `Cargo.toml`. The same executable is both the test
//! runner and, when started with `FAKE_FLAG`, the fake app-server child. A
//! libtest runner would print its banner on stdout and corrupt the JSON-RPC
//! stream, so `main` dispatches by hand and the fake runs on every OS without
//! a shell or script interpreter.
//!
//! Fake turn behaviour is chosen by the prompt:
//!
//! * `HANG`: accept the turn, then wait; honour `turn/interrupt`.
//! * `DEAF`: accept the turn, then ignore everything, including interrupts.
//! * `APPROVE <command>`: ask for command approval and echo the decision.
//! * `MALFORMED`: write a non-JSON line.
//! * `EXIT`: exit with code 3.
//! * `FAIL`: finish the turn with status `failed`.
//! * `NOISY`: send unmodelled auxiliary notifications, then a full turn.
//! * `USAGE`, `USAGE ZERO`, `USAGE ABSENT`: emit usage fixtures before completion.
//! * `USAGE EARLY`: emit a usage snapshot between turn/started and the reply.
//! * `USAGE UNCONFIRMED`: finish without acknowledging the turn.
//! * `USAGE RESET`: lower cumulative counts, then continue counting.
//! * anything else: stream a full turn and echo the prompt.

#![allow(clippy::unwrap_used, clippy::print_stdout, clippy::print_stderr)]

use std::future::Future;
use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use vyane_core::Usage;
use vyane_core::env::EnvPolicy;
use vyane_core::error::{ErrorKind, VyaneError};
use vyane_core::proc::pid_running;
use vyane_core::target::{ModelId, Protocol, Sandbox};
use vyane_core::task::GenParams;
use vyane_core::traits::{Harness, HarnessJob, HarnessStreamEvent, PlanEntryStatus};
use vyane_harness::sandbox::landlock::LandlockPolicy;
use vyane_harness::sandbox::seatbelt::SeatbeltPolicy;
use vyane_harness::sandbox::{NetworkAccess, SandboxWrapConfig};
use vyane_harness::{
    CodexAppServerHarness, CodexApprovalDecision, CodexApprovalKind, CodexApprovalRequest,
};

const FAKE_FLAG: &str = "--vyane-fake-codex-app-server";
const SLEEPER_FLAG: &str = "--vyane-fake-sleeper";
const TREE_FLAG: &str = "--tree";
const MARKER_FLAG: &str = "--vyane-write-marker";
const FAKE_SECRET: &str = "sk-fakeprobe0123456789abcdef";
const ARG_SECRET: &str = "argv-secret-hunter2";
const ENV_SECRET: &str = "env-secret-hunter2";

// ---------------------------------------------------------------- fake side

struct Fake {
    out: std::io::Stdout,
    threads: u32,
    turns: u32,
    /// Turn waiting for an approval reply: (thread, turn).
    awaiting_approval: Option<(String, String)>,
    /// Turn that is hanging: (thread, turn, honour interrupts).
    hanging: Option<(String, String, bool)>,
}

impl Fake {
    fn send(&mut self, value: Value) {
        let mut out = self.out.lock();
        writeln!(out, "{value}").unwrap();
        out.flush().unwrap();
    }

    fn reply(&mut self, id: &Value, result: Value) {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn complete(&mut self, thread: &str, turn: &str, status: &str) {
        let mut turn_body = json!({ "id": turn, "status": status });
        if status == "failed" {
            turn_body["error"] = json!({ "message": "fake turn failure" });
        }
        self.notify(
            "turn/completed",
            json!({ "threadId": thread, "turn": turn_body }),
        );
    }

    fn delta(&mut self, thread: &str, turn: &str, text: &str) {
        self.notify(
            "item/agentMessage/delta",
            json!({ "threadId": thread, "turnId": turn, "itemId": "msg-1", "delta": text }),
        );
    }

    fn usage(&mut self, thread: &str, turn: &str, total: Value) {
        self.notify(
            "thread/tokenUsage/updated",
            json!({"threadId": thread, "turnId": turn, "tokenUsage": {
                "total": total,
                "last": {"inputTokens": 1, "outputTokens": 2, "cachedInputTokens": 1,
                         "reasoningOutputTokens": 1, "totalTokens": 3},
                "modelContextWindow": 4096
            }}),
        );
    }

    fn full_turn(&mut self, thread: &str, turn: &str, prompt: &str) {
        self.notify(
            "turn/plan/updated",
            json!({
                "threadId": thread,
                "turnId": turn,
                "plan": [
                    { "step": "read the task", "status": "completed" },
                    { "step": "answer", "status": "inProgress" },
                ],
            }),
        );
        self.notify(
            "item/reasoning/summaryTextDelta",
            json!({
                "threadId": thread, "turnId": turn, "itemId": "rs-1",
                "delta": "thinking it over", "summaryIndex": 0,
            }),
        );
        let command = json!({ "id": "cmd-1", "type": "commandExecution", "command": "ls -la" });
        let mut started = command.clone();
        started["status"] = json!("inProgress");
        self.notify(
            "item/started",
            json!({ "threadId": thread, "turnId": turn, "item": started }),
        );
        let mut done = command;
        done["status"] = json!("completed");
        self.notify(
            "item/completed",
            json!({ "threadId": thread, "turnId": turn, "item": done }),
        );
        let header = format!("pid={} turn={} ", std::process::id(), self.turns);
        self.delta(thread, turn, &header);
        self.delta(thread, turn, &format!("echo={prompt} "));
        self.delta(thread, turn, &format!("key {FAKE_SECRET}"));
        self.complete(thread, turn, "completed");
    }

    fn turn_start(&mut self, id: &Value, params: &Value) {
        let thread = params["threadId"].as_str().unwrap().to_string();
        let prompt = params["input"][0]["text"].as_str().unwrap().to_string();
        self.turns += 1;
        let turn = format!("turn-{}", self.turns);
        if prompt == "MALFORMED" {
            let mut out = self.out.lock();
            writeln!(out, "this is not json").unwrap();
            out.flush().unwrap();
            return;
        }
        if prompt == "EXIT" {
            std::process::exit(3);
        }
        if matches!(prompt.as_str(), "USAGE EARLY" | "USAGE UNCONFIRMED") {
            self.notify(
                "turn/started",
                json!({ "threadId": thread, "turn": { "id": turn, "status": "inProgress" } }),
            );
            self.usage(
                &thread,
                &turn,
                json!({
                    "inputTokens": 5, "outputTokens": 2, "reasoningOutputTokens": 1
                }),
            );
            let reply = json!({ "turn": { "id": turn, "status": "inProgress" } });
            if prompt == "USAGE EARLY" {
                self.reply(id, reply);
            }
            self.full_turn(&thread, &turn, &prompt);
            return;
        }
        self.reply(
            id,
            json!({ "turn": { "id": turn, "status": "inProgress" } }),
        );
        self.notify(
            "turn/started",
            json!({ "threadId": thread, "turn": { "id": turn, "status": "inProgress" } }),
        );
        if prompt == "HANG" || prompt == "DEAF" {
            self.hanging = Some((thread, turn, prompt == "HANG"));
        } else if let Some(command) = prompt.strip_prefix("APPROVE ") {
            self.send(json!({
                "jsonrpc": "2.0",
                "id": "approval-1",
                "method": "item/commandExecution/requestApproval",
                "params": {
                    "threadId": thread, "turnId": turn, "itemId": "cmd-9",
                    "command": command, "reason": "needs network",
                },
            }));
            self.awaiting_approval = Some((thread, turn));
        } else if prompt == "FAIL" {
            self.complete(&thread, &turn, "failed");
        } else if prompt.starts_with("USAGE") {
            let latest = match prompt.as_str() {
                "USAGE ZERO" => json!({
                    "inputTokens": 0, "outputTokens": 0, "cachedInputTokens": 0,
                    "reasoningOutputTokens": 0, "totalTokens": 0
                }),
                "USAGE ABSENT" => json!({"inputTokens": 100, "outputTokens": 40}),
                _ => json!({
                    "inputTokens": 100, "outputTokens": 40, "cachedInputTokens": 12,
                    "reasoningOutputTokens": 7, "totalTokens": 140
                }),
            };
            if prompt != "USAGE ZERO" {
                self.usage(
                    &thread,
                    &turn,
                    json!({
                        "inputTokens": 10, "outputTokens": 4, "cachedInputTokens": 2,
                        "reasoningOutputTokens": 1
                    }),
                );
                self.usage(&thread, &turn, latest.clone());
            }
            self.usage(&thread, &turn, latest);
            if prompt == "USAGE RESET" {
                for (input, output, cache, reasoning) in
                    [(3, 2, 1, 0), (23, 10, 5, 2), (23, 10, 5, 2)]
                {
                    self.usage(
                        &thread,
                        &turn,
                        json!({
                            "inputTokens":input, "outputTokens":output,
                            "cachedInputTokens":cache, "reasoningOutputTokens":reasoning
                        }),
                    );
                }
            }
            self.usage(
                "different-thread",
                &turn,
                json!({"inputTokens":300,"outputTokens":400}),
            );
            self.usage(
                &thread,
                "previous-turn",
                json!({"inputTokens":500,"outputTokens":600}),
            );
            self.usage(
                &thread,
                &turn,
                json!({"inputTokens":1000,"outputTokens":"2000"}),
            );
            self.full_turn(&thread, &turn, &prompt);
            // This arrives after settlement. A later fresh job must not
            // inherit it even though the resident child is reused.
            self.usage(
                &thread,
                &turn,
                json!({"inputTokens":9000,"outputTokens":9000}),
            );
        } else if prompt == "NOISY" {
            self.notify(
                "thread/tokenUsage/updated",
                json!({ "threadId": thread, "turnId": turn, "tokenUsage": { "total": 42 } }),
            );
            self.notify(
                "account/rateLimits/updated",
                json!({ "primary": { "usedPercent": 10 } }),
            );
            self.full_turn(&thread, &turn, &prompt);
            self.notify("server/heartbeat", json!({}));
        } else {
            self.full_turn(&thread, &turn, &prompt);
        }
    }

    fn handle(&mut self, message: &Value) {
        let method = message["method"].as_str().unwrap_or_default();
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        if message.get("response").is_some() {
            let decision = message["response"]["decision"]
                .as_str()
                .unwrap_or("missing")
                .to_string();
            if let Some((thread, turn)) = self.awaiting_approval.take() {
                self.delta(&thread, &turn, &format!("decision={decision}"));
                self.complete(&thread, &turn, "completed");
            }
            return;
        }
        if matches!(&self.hanging, Some((_, _, false))) {
            // Deaf: ignore every later frame.
            return;
        }
        match method {
            "initialize" => self.reply(&id, json!({ "userAgent": "fake-app-server/1.0" })),
            "initialized" => {}
            "thread/start" => {
                self.threads += 1;
                let thread = format!("thr-{}", self.threads);
                self.reply(&id, json!({ "thread": { "id": thread } }));
                self.notify("thread/started", json!({ "thread": { "id": thread } }));
            }
            "thread/resume" => {
                let thread = message["params"]["threadId"].as_str().unwrap().to_string();
                self.reply(&id, json!({ "thread": { "id": thread } }));
            }
            "turn/start" => self.turn_start(&id, &message["params"]),
            "turn/interrupt" => {
                self.reply(&id, json!({}));
                if let Some((thread, turn, _)) = self.hanging.take() {
                    self.complete(&thread, &turn, "interrupted");
                }
            }
            _ => {}
        }
    }
}

fn try_write_marker(args: &[String]) {
    let Some(index) = args.iter().position(|arg| arg == MARKER_FLAG) else {
        return;
    };
    let Some(path) = args.get(index + 1) else {
        return;
    };
    // Ignore the error. A sandbox that denies the write must still be able to
    // speak JSON-RPC, and a refused spawn never reaches this line.
    let _ = std::fs::write(path, b"ran");
}

// The grandchild is deliberately left running: the harness must reap it.
#[allow(clippy::zombie_processes)]
fn run_fake(args: &[String]) -> ! {
    try_write_marker(args);
    if let Some(index) = args.iter().position(|arg| arg == TREE_FLAG) {
        // Start a grandchild that outlives nothing on its own and record
        // both process ids for the orphan check.
        let pidfile = PathBuf::from(&args[index + 1]);
        let sleeper = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(SLEEPER_FLAG)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::fs::write(&pidfile, format!("{} {}", std::process::id(), sleeper.id())).unwrap();
    }
    eprintln!("fake app-server stderr noise {FAKE_SECRET}");
    let mut fake = Fake {
        out: std::io::stdout(),
        threads: 0,
        turns: 0,
        awaiting_approval: None,
        hanging: None,
    };
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let message: Value = serde_json::from_str(&line).unwrap();
        fake.handle(&message);
    }
    std::process::exit(0);
}

// ---------------------------------------------------------------- test side

fn fake_harness(extra: &[String]) -> CodexAppServerHarness {
    let exe = std::env::current_exe().unwrap();
    let mut args = vec![FAKE_FLAG.to_string()];
    args.extend(extra.iter().cloned());
    CodexAppServerHarness::with_command(exe.to_string_lossy().into_owned(), args)
        .with_shutdown_grace(Duration::from_millis(500))
        .with_interrupt_grace(Duration::from_secs(5))
}

fn marker_harness(
    marker: &Path,
    extra: &[String],
    sandbox: Option<SandboxWrapConfig>,
) -> CodexAppServerHarness {
    let mut args = vec![
        MARKER_FLAG.to_string(),
        marker.to_string_lossy().into_owned(),
        format!("--note={ARG_SECRET}"),
    ];
    args.extend(extra.iter().cloned());
    let harness = fake_harness(&args);
    match sandbox {
        Some(config) => harness.with_sandbox_wrap(config),
        None => harness,
    }
}

fn job_with_secret(prompt: &str) -> HarnessJob {
    let mut job = job(prompt);
    job.env = EnvPolicy::scrubbed().inject("SECRET_TOKEN", ENV_SECRET);
    job
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(ARG_SECRET), "{text}");
    assert!(!text.contains(ENV_SECRET), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

fn assert_sanitized(err: &VyaneError, marker: &Path) {
    assert_no_secret(&err.message);
    assert_no_secret(&err.to_string());
    let marker_text = marker.to_string_lossy();
    assert!(
        !err.message.contains(marker_text.as_ref()),
        "{}",
        err.message
    );
    assert!(!err.to_string().contains(marker_text.as_ref()), "{err}");
    let exe = std::env::current_exe().unwrap();
    let exe_name = exe.file_name().unwrap().to_string_lossy();
    assert!(!err.message.contains(exe_name.as_ref()), "{}", err.message);
    assert!(err.source.is_none());
}

fn job(prompt: &str) -> HarnessJob {
    HarnessJob {
        prompt: prompt.to_string(),
        model: ModelId::new(""),
        protocol: Protocol::OpenaiResponses,
        endpoint: None,
        params: GenParams::default(),
        workdir: None,
        sandbox: Sandbox::ReadOnly,
        resume: None,
        env: EnvPolicy::scrubbed(),
        timeout: None,
        harness_lifecycle_reporter: None,
    }
}

fn resumed(prompt: &str, thread: &str) -> HarnessJob {
    let mut job = job(prompt);
    job.resume = Some(thread.to_string());
    job
}

fn pid_in(text: &str) -> String {
    text.split_whitespace()
        .find_map(|word| word.strip_prefix("pid="))
        .unwrap()
        .to_string()
}

async fn wait_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if !pid_running(i64::from(pid)).unwrap_or(false) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn read_tree_pids(path: &Path) -> (u32, u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let mut parts = text.split_whitespace();
            if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
                return (a.parse().unwrap(), b.parse().unwrap());
            }
        }
        assert!(Instant::now() < deadline, "tree pid file never appeared");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn multi_turn_reuses_one_child_and_threads() {
    let harness = fake_harness(&[]);
    let first = harness
        .run(job("first"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(first.native_session_id.as_deref(), Some("thr-1"));
    assert!(first.text.contains("turn=1"), "{}", first.text);
    assert!(first.text.contains("echo=first"), "{}", first.text);
    let pid = pid_in(&first.text);
    assert_eq!(
        harness.server_pid().await.map(|pid| pid.to_string()),
        Some(pid.clone())
    );

    // Same thread, same child: no new thread and no resume request.
    let second = harness
        .run(resumed("second", "thr-1"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(second.native_session_id.as_deref(), Some("thr-1"));
    assert!(second.text.contains("turn=2"), "{}", second.text);
    assert_eq!(pid_in(&second.text), pid);

    // An unknown id is resumed through `thread/resume` on the same child.
    let third = harness
        .run(resumed("third", "thr-legacy"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(third.native_session_id.as_deref(), Some("thr-legacy"));
    assert_eq!(pid_in(&third.text), pid);

    // A fresh job opens a new thread on the same child.
    let fourth = harness
        .run(job("fourth"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(fourth.native_session_id.as_deref(), Some("thr-2"));
    assert_eq!(pid_in(&fourth.text), pid);
    harness.shutdown().await.unwrap();
    assert!(harness.server_pid().await.is_none());
}

async fn usage_reported_only_for_this_fresh_thread_and_turn() {
    let harness = fake_harness(&[]);
    let first = harness
        .run(job("USAGE"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(first.native_session_id.as_deref(), Some("thr-1"));
    assert_eq!(
        first.usage,
        Some(Usage {
            input_tokens: 100,
            output_tokens: 40,
            reasoning_tokens: Some(7),
            cached_input_tokens: Some(12),
        })
    );
    let continued = harness
        .run(resumed("USAGE", "thr-1"), CancellationToken::new())
        .await
        .unwrap();
    assert!(continued.usage.is_none());
    assert_eq!(continued.native_session_id.as_deref(), Some("thr-1"));
    let attached = harness
        .run(resumed("USAGE", "other-thread"), CancellationToken::new())
        .await
        .unwrap();
    assert!(attached.usage.is_none());
    assert_eq!(attached.native_session_id.as_deref(), Some("other-thread"));
    let unrelated = harness
        .run(job("fresh without telemetry"), CancellationToken::new())
        .await
        .unwrap();
    assert!(unrelated.usage.is_none());
    assert_eq!(pid_in(&unrelated.text), pid_in(&first.text));
    harness.shutdown().await.unwrap();
}

async fn usage_distinguishes_explicit_zero_from_missing_details() {
    let harness = fake_harness(&[]);
    let zero = harness
        .run(job("USAGE ZERO"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        zero.usage,
        Some(Usage {
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: Some(0),
            cached_input_tokens: Some(0),
        })
    );
    let absent = harness
        .run(job("USAGE ABSENT"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        absent.usage,
        Some(Usage {
            input_tokens: 100,
            output_tokens: 40,
            reasoning_tokens: None,
            cached_input_tokens: None,
        })
    );
    harness.shutdown().await.unwrap();
}

async fn usage_can_precede_the_matching_turn_start_response() {
    let harness = fake_harness(&[]);
    let outcome = harness
        .run(job("USAGE EARLY"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.usage,
        Some(Usage {
            input_tokens: 5,
            output_tokens: 2,
            reasoning_tokens: Some(1),
            cached_input_tokens: None,
        })
    );
    let unconfirmed = harness
        .run(job("USAGE UNCONFIRMED"), CancellationToken::new())
        .await
        .unwrap();
    assert!(unconfirmed.usage.is_none());
    harness.shutdown().await.unwrap();
}

async fn usage_accumulates_positive_deltas_after_a_counter_reset() {
    let harness = fake_harness(&[]);
    let outcome = harness
        .run(job("USAGE RESET"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        outcome.usage,
        Some(Usage {
            input_tokens: 120,
            output_tokens: 48,
            reasoning_tokens: Some(9),
            cached_input_tokens: Some(16),
        })
    );
    harness.shutdown().await.unwrap();
}

async fn stream_projects_all_five_event_kinds_and_masks_secrets() {
    let harness = fake_harness(&[]);
    let events: Arc<Mutex<Vec<HarnessStreamEvent>>> = Arc::default();
    let sink = Arc::clone(&events);
    let outcome = harness
        .run_stream(
            job("stream please"),
            CancellationToken::new(),
            Box::new(move |event| sink.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    let events = events.lock().unwrap().clone();
    let has = |pred: &dyn Fn(&HarnessStreamEvent) -> bool| events.iter().any(pred);
    assert!(has(&|e| matches!(e, HarnessStreamEvent::Delta(_))));
    assert!(has(
        &|e| matches!(e, HarnessStreamEvent::ReasoningDelta(text) if text == "thinking it over")
    ));
    assert!(has(&|e| matches!(
        e,
        HarnessStreamEvent::ToolUse { name, summary } if name == "command" && summary == "ls -la"
    )));
    assert!(has(&|e| matches!(
        e,
        HarnessStreamEvent::ToolResult { name, is_error: false, .. } if name == "command"
    )));
    assert!(has(&|e| matches!(
        e,
        HarnessStreamEvent::Plan { entries }
            if entries.len() == 2 && entries[1].status == PlanEntryStatus::InProgress
    )));
    // The streamed deltas and the final answer agree.
    let streamed: String = events
        .iter()
        .filter_map(|event| match event {
            HarnessStreamEvent::Delta(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(streamed, outcome.text);
    // Credential-shaped text is masked before it reaches any caller.
    assert!(!outcome.text.contains(FAKE_SECRET), "{}", outcome.text);
    for event in &events {
        assert!(!format!("{event:?}").contains(FAKE_SECRET));
    }
    harness.shutdown().await.unwrap();
}

async fn approval_is_declined_by_default() {
    let harness = fake_harness(&[]);
    let outcome = harness
        .run(job("APPROVE curl example.test"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(outcome.text, "decision=decline");
    harness.shutdown().await.unwrap();
}

async fn approval_handler_can_accept() {
    let seen: Arc<Mutex<Vec<CodexApprovalRequest>>> = Arc::default();
    let record = Arc::clone(&seen);
    let harness = fake_harness(&[]).with_approval_handler(move |request| {
        record.lock().unwrap().push(request.clone());
        CodexApprovalDecision::Accept
    });
    let outcome = harness
        .run(job("APPROVE cargo fetch"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(outcome.text, "decision=accept");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].kind, CodexApprovalKind::Command);
    assert_eq!(seen[0].command.as_deref(), Some("cargo fetch"));
    assert_eq!(seen[0].reason.as_deref(), Some("needs network"));
    harness.shutdown().await.unwrap();
}

async fn cancel_interrupts_turn_and_keeps_child() {
    let harness = fake_harness(&[]);
    let warm = harness
        .run(job("warm"), CancellationToken::new())
        .await
        .unwrap();
    let pid = pid_in(&warm.text);
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        trigger.cancel();
    });
    let started = Instant::now();
    let error = harness.run(job("HANG"), cancel).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(4));
    // The interrupted turn ended cleanly, so the child is reused.
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(pid_in(&after.text), pid);
    harness.shutdown().await.unwrap();
}

async fn timeout_interrupts_turn() {
    let harness = fake_harness(&[]);
    let mut hang = job("HANG");
    hang.timeout = Some(Duration::from_millis(300));
    let error = harness
        .run(hang, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Timeout);
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert!(after.text.contains("echo=after"));
    harness.shutdown().await.unwrap();
}

async fn ignored_interrupt_kills_child() {
    let harness = fake_harness(&[]).with_interrupt_grace(Duration::from_millis(300));
    harness
        .run(job("warm"), CancellationToken::new())
        .await
        .unwrap();
    let pid = harness.server_pid().await.unwrap();
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.cancel();
    });
    let error = harness.run(job("DEAF"), cancel).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Cancelled);
    assert!(harness.server_pid().await.is_none());
    assert!(wait_gone(pid).await, "deaf child {pid} survived");
    // The next run starts a fresh child.
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(pid_in(&after.text), pid.to_string());
    harness.shutdown().await.unwrap();
}

async fn malformed_frame_fails_closed() {
    let harness = fake_harness(&[]);
    harness
        .run(job("warm"), CancellationToken::new())
        .await
        .unwrap();
    let pid = harness.server_pid().await.unwrap();
    let error = harness
        .run(job("MALFORMED"), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::HarnessFailed);
    assert!(!error.message.contains("this is not json"));
    assert!(harness.server_pid().await.is_none());
    assert!(wait_gone(pid).await, "poisoned child {pid} survived");
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert_ne!(pid_in(&after.text), pid.to_string());
    harness.shutdown().await.unwrap();
}

async fn early_exit_fails_closed() {
    let harness = fake_harness(&[]);
    let error = harness
        .run(job("EXIT"), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::HarnessFailed);
    assert!(harness.server_pid().await.is_none());
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert!(after.text.contains("echo=after"));
    harness.shutdown().await.unwrap();
}

async fn unknown_notifications_keep_child_alive() {
    let harness = fake_harness(&[]);
    let warm = harness
        .run(job("warm"), CancellationToken::new())
        .await
        .unwrap();
    let pid = pid_in(&warm.text);
    let noisy = harness
        .run(job("NOISY"), CancellationToken::new())
        .await
        .unwrap();
    assert!(noisy.text.contains("echo=NOISY"), "{}", noisy.text);
    assert_eq!(pid_in(&noisy.text), pid);
    // The heartbeat sent after the turn finished is consumed by the next
    // turn and ignored; the same child completes it.
    let after = harness
        .run(job("after"), CancellationToken::new())
        .await
        .unwrap();
    assert!(after.text.contains("echo=after"), "{}", after.text);
    assert_eq!(pid_in(&after.text), pid);
    assert_eq!(
        harness.server_pid().await.map(|pid| pid.to_string()),
        Some(pid)
    );
    harness.shutdown().await.unwrap();
}

async fn failed_turn_is_reported_and_child_kept() {
    let harness = fake_harness(&[]);
    let error = harness
        .run(job("FAIL"), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::HarnessFailed);
    assert!(
        error.message.contains("fake turn failure"),
        "{}",
        error.message
    );
    assert!(harness.server_pid().await.is_some());
    harness.shutdown().await.unwrap();
}

async fn shutdown_reaps_the_whole_tree() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("tree.pids");
    let harness = fake_harness(&[
        TREE_FLAG.to_string(),
        pidfile.to_string_lossy().into_owned(),
    ]);
    harness
        .run(job("tree"), CancellationToken::new())
        .await
        .unwrap();
    let (server, sleeper) = read_tree_pids(&pidfile).await;
    assert!(pid_running(i64::from(sleeper)).unwrap());
    harness.shutdown().await.unwrap();
    assert!(wait_gone(server).await, "server {server} survived shutdown");
    assert!(
        wait_gone(sleeper).await,
        "grandchild {sleeper} survived shutdown"
    );
}

async fn drop_reaps_the_whole_tree() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("tree.pids");
    let harness = fake_harness(&[
        TREE_FLAG.to_string(),
        pidfile.to_string_lossy().into_owned(),
    ]);
    harness
        .run(job("tree"), CancellationToken::new())
        .await
        .unwrap();
    let (server, sleeper) = read_tree_pids(&pidfile).await;
    drop(harness);
    assert!(wait_gone(server).await, "server {server} survived drop");
    assert!(
        wait_gone(sleeper).await,
        "grandchild {sleeper} survived drop"
    );
}

async fn missing_binary_is_spawn_failed() {
    let harness = CodexAppServerHarness::with_command(
        "vyane-definitely-missing-codex-app-server",
        ["app-server"],
    );
    assert!(!harness.available().await);
    let error = harness
        .run(job("x"), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::SpawnFailed);
}

async fn passthrough_sandbox_runs_and_reuses_one_child() {
    let dir = tempfile::tempdir().unwrap();
    for (name, sandbox) in [
        ("default", None),
        ("disabled", Some(SandboxWrapConfig::disabled())),
    ] {
        let marker = dir.path().join(format!("{name}.txt"));
        let harness = marker_harness(&marker, &[], sandbox);
        let first = harness
            .run(job_with_secret("one"), CancellationToken::new())
            .await
            .unwrap();
        assert!(
            marker.is_file(),
            "{name} child did not run; text={}",
            first.text
        );
        assert!(first.text.contains("echo=one"), "{}", first.text);
        assert_no_secret(&first.text);
        let pid = pid_in(&first.text);
        let second = harness
            .run(job_with_secret("two"), CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(pid_in(&second.text), pid, "{name} restarted the child");
        assert_no_secret(&second.text);
        harness.shutdown().await.unwrap();
        assert!(harness.server_pid().await.is_none());
    }
}

async fn refuse(sandbox: SandboxWrapConfig, marker: &Path, extra: &[String]) -> VyaneError {
    let harness = marker_harness(marker, extra, Some(sandbox));
    let err = harness
        .run(
            job_with_secret("should-not-start"),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        !marker.exists(),
        "child ran despite the sandbox refusal: {}",
        err.message
    );
    assert!(harness.server_pid().await.is_none());
    assert_sanitized(&err, marker);
    err
}

async fn enabled_sandbox_fails_closed_before_any_child() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    let home = dir.path().join("home");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let seatbelt = SandboxWrapConfig::enabled(SeatbeltPolicy::new(&work).home_dir(&home));

    #[cfg(not(target_os = "macos"))]
    {
        let marker = dir.path().join("seatbelt-ran.txt");
        let err = refuse(seatbelt.clone(), &marker, &[]).await;
        assert_eq!(err.kind, ErrorKind::Unsupported, "{}", err.message);
        assert!(
            err.message.contains("seatbelt") || err.message.contains("not supported"),
            "{}",
            err.message
        );
    }

    let marker = dir.path().join("invalid-ran.txt");
    let invalid = SandboxWrapConfig::enabled(
        SeatbeltPolicy::new(&work)
            .home_dir(&home)
            .writable_root(dir.path().join("extra")),
    );
    let err = refuse(invalid, &marker, &[]).await;
    #[cfg(target_os = "macos")]
    {
        assert_eq!(err.kind, ErrorKind::Config, "{}", err.message);
        assert!(
            err.message.contains("invalid") || err.message.contains("read-only"),
            "{}",
            err.message
        );
    }
    #[cfg(not(target_os = "macos"))]
    assert_eq!(err.kind, ErrorKind::Unsupported, "{}", err.message);

    let marker = dir.path().join("nul-ran.txt");
    let err = refuse(seatbelt, &marker, &[format!("{ARG_SECRET}\0")]).await;
    assert_eq!(err.kind, ErrorKind::Config, "{}", err.message);
    assert!(
        err.message.contains("argument") && err.message.contains("NUL"),
        "{}",
        err.message
    );

    let marker = dir.path().join("landlock-ran.txt");
    let landlock = SandboxWrapConfig::enabled(
        LandlockPolicy::new(work.to_string_lossy().into_owned(), 6)
            .home_dir(home.to_string_lossy().into_owned())
            .network(NetworkAccess::Loopback),
    );
    let err = refuse(landlock, &marker, &[]).await;
    #[cfg(target_os = "linux")]
    assert_eq!(err.kind, ErrorKind::Config, "{}", err.message);
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(err.kind, ErrorKind::Unsupported, "{}", err.message);
        assert!(
            err.message.contains("landlock") || err.message.contains("not supported"),
            "{}",
            err.message
        );
    }
}

#[cfg(target_os = "macos")]
async fn seatbelt_wrap_runs_the_turn_and_blocks_outside_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let work = root.join("work");
    let home = root.join("home");
    let outside = root.join("outside");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let marker = outside.join("ran.txt");
    let harness = marker_harness(
        &marker,
        &[],
        Some(SandboxWrapConfig::enabled(
            SeatbeltPolicy::new(&work).home_dir(&home),
        )),
    );
    let outcome = harness
        .run(job_with_secret("sandboxed"), CancellationToken::new())
        .await
        .unwrap();
    assert!(outcome.text.contains("echo=sandboxed"), "{}", outcome.text);
    assert_no_secret(&outcome.text);
    assert!(
        !marker.exists(),
        "seatbelt allowed a write outside the workspace"
    );
    assert!(harness.server_pid().await.is_some());
    harness.shutdown().await.unwrap();
}

async fn lifecycle_reporter_is_refused() {
    let harness = fake_harness(&[]);
    let mut with_reporter = job("x");
    with_reporter.harness_lifecycle_reporter =
        Some(vyane_core::HarnessLifecycleReporter::new(|_event| Ok(())));
    let error = harness
        .run(with_reporter, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Unsupported);
    assert!(harness.server_pid().await.is_none());
}

type Case = (
    &'static str,
    fn() -> Pin<Box<dyn Future<Output = ()> + Send>>,
);

macro_rules! case {
    ($name:ident) => {
        (stringify!($name), || Box::pin($name()))
    };
}

#[cfg(target_os = "macos")]
fn platform_cases() -> Vec<Case> {
    vec![case!(seatbelt_wrap_runs_the_turn_and_blocks_outside_writes)]
}

#[cfg(not(target_os = "macos"))]
fn platform_cases() -> Vec<Case> {
    Vec::new()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == SLEEPER_FLAG) {
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    if args.iter().any(|arg| arg == FAKE_FLAG) {
        run_fake(&args);
    }
    // `--list` support keeps `cargo test -- --list` and nextest discovery quiet.
    if args.iter().any(|arg| arg == "--list") {
        return;
    }
    // Accept the libtest arguments CI may pass: positional name filters,
    // `--skip <pattern>`, and flags with or without a separate value.
    let mut filters: Vec<String> = Vec::new();
    let mut skips: Vec<String> = Vec::new();
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--skip" => skips.extend(rest.next().cloned()),
            "--test-threads" | "--format" | "--color" | "--logfile" | "-Z" | "--shuffle-seed" => {
                rest.next();
            }
            flag if flag.starts_with('-') => {}
            filter => filters.push(filter.to_string()),
        }
    }
    let mut cases: Vec<Case> = vec![
        case!(multi_turn_reuses_one_child_and_threads),
        case!(usage_reported_only_for_this_fresh_thread_and_turn),
        case!(usage_distinguishes_explicit_zero_from_missing_details),
        case!(usage_can_precede_the_matching_turn_start_response),
        case!(usage_accumulates_positive_deltas_after_a_counter_reset),
        case!(stream_projects_all_five_event_kinds_and_masks_secrets),
        case!(approval_is_declined_by_default),
        case!(approval_handler_can_accept),
        case!(cancel_interrupts_turn_and_keeps_child),
        case!(timeout_interrupts_turn),
        case!(ignored_interrupt_kills_child),
        case!(malformed_frame_fails_closed),
        case!(early_exit_fails_closed),
        case!(unknown_notifications_keep_child_alive),
        case!(failed_turn_is_reported_and_child_kept),
        case!(shutdown_reaps_the_whole_tree),
        case!(drop_reaps_the_whole_tree),
        case!(missing_binary_is_spawn_failed),
        case!(lifecycle_reporter_is_refused),
        case!(passthrough_sandbox_runs_and_reuses_one_child),
        case!(enabled_sandbox_fails_closed_before_any_child),
    ];
    cases.extend(platform_cases());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut failed = Vec::new();
    let mut ran = 0;
    for (name, case) in cases {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            continue;
        }
        if skips.iter().any(|skip| name.contains(skip.as_str())) {
            continue;
        }
        ran += 1;
        let result = runtime.block_on(async move {
            tokio::time::timeout(Duration::from_secs(60), tokio::spawn(case())).await
        });
        match result {
            Ok(Ok(())) => println!("test {name} ... ok"),
            Ok(Err(_panic)) => {
                println!("test {name} ... FAILED");
                failed.push(name);
            }
            Err(_) => {
                println!("test {name} ... FAILED (timed out)");
                failed.push(name);
            }
        }
    }
    println!(
        "\ntest result: {}. {} passed; {} failed",
        if failed.is_empty() { "ok" } else { "FAILED" },
        ran - failed.len(),
        failed.len()
    );
    if !failed.is_empty() {
        std::process::exit(1);
    }
}
