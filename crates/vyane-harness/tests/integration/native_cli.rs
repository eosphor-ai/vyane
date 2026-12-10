//! Native executable coverage shared by Windows and Unix; no shell or login.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use vyane_core::env::EnvPolicy;
use vyane_core::error::ErrorKind;
use vyane_core::target::{ModelId, Protocol, Sandbox, Secret};
use vyane_core::task::GenParams;
use vyane_core::traits::{Harness, HarnessJob};
use vyane_core::{HarnessLifecycleEvent, HarnessLifecycleReporter};
use vyane_harness::{ClaudeCodeHarness, CodexCliHarness};

fn compiled_fixture() -> &'static Path {
    static BIN: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    &BIN.get_or_init(|| {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("fixture space 中文");
        std::fs::create_dir(&directory).unwrap();
        let binary = directory.join(format!("fake-cli{}", std::env::consts::EXE_SUFFIX));
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/native_cli.rs");
        let mut compiler =
            Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
        compiler
            .arg(source)
            .arg("--edition=2024")
            .arg("-o")
            .arg(&binary);
        if let Some(linker) = std::env::var_os("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER") {
            compiler
                .arg("-C")
                .arg(format!("linker={}", linker.to_string_lossy()));
        }
        if let Ok(flags) = std::env::var("RUSTFLAGS") {
            compiler.args(flags.split_whitespace());
        }
        let output = compiler.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (root, binary)
    })
    .1
}

fn captured_args(path: &Path) -> Vec<String> {
    let bytes = std::fs::read(path).unwrap();
    let mut bytes = bytes.as_slice();
    let mut args = Vec::new();
    while !bytes.is_empty() {
        let length = u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
        args.push(String::from_utf8(bytes[8..8 + length].to_vec()).unwrap());
        bytes = &bytes[8 + length..];
    }
    args
}

fn fixture_job(prompt: &str, directory: &Path, mode: Option<&str>) -> HarnessJob {
    let mut env = EnvPolicy::scrubbed();
    env.inject.insert(
        "VYANE_FIXTURE_DIR".into(),
        Secret::new(directory.to_string_lossy()),
    );
    if let Some(mode) = mode {
        env.inject
            .insert("VYANE_FIXTURE_MODE".into(), Secret::new(mode));
    }
    HarnessJob {
        prompt: prompt.into(),
        model: ModelId::new("fixture-model"),
        protocol: Protocol::OpenaiResponses,
        endpoint: None,
        params: GenParams::default(),
        workdir: Some(directory.to_path_buf()),
        sandbox: Sandbox::ReadOnly,
        resume: None,
        env,
        timeout: Some(Duration::from_secs(15)),
        harness_lifecycle_reporter: None,
    }
}

fn assert_argv_has_no_prompt(args: &[String], prompt: &str, codex: bool) {
    assert!(!args.iter().any(|arg| arg == "--"), "{args:?}");
    assert!(
        !args.iter().any(|arg| arg == prompt || arg.contains(prompt)),
        "prompt leaked into argv: {args:?}"
    );
    assert!(
        !args
            .iter()
            .any(|arg| arg.contains('\n') || arg.contains('\r')),
        "newline leaked into argv: {args:?}"
    );
    if codex {
        assert_eq!(args.last().map(String::as_str), Some("-"), "{args:?}");
    } else {
        assert_ne!(args.last().map(String::as_str), Some("-"), "{args:?}");
    }
}

#[tokio::test]
async fn native_executable_handles_unicode_spaces_crlf_and_literal_prompt() {
    let binary = compiled_fixture();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("work space 中文");
    std::fs::create_dir(&directory).unwrap();

    let prompt = "--literal & echo injected | 中文\r\nsecond line";
    for codex in [false, true] {
        let harness: Box<dyn Harness> = if codex {
            Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
        } else {
            Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                binary.to_string_lossy(),
                Vec::new(),
            ))
        };
        for stream in [false, true] {
            let job = fixture_job(prompt, &directory, None);
            let outcome = if stream {
                harness
                    .run_stream(job, CancellationToken::new(), Box::new(|_| {}))
                    .await
            } else {
                harness.run(job, CancellationToken::new()).await
            }
            .unwrap();
            assert_eq!(outcome.text.trim(), "fixture final");
            assert_eq!(
                outcome.native_session_id.as_deref(),
                Some("fixture-session")
            );
            let args = captured_args(&directory.join("argv.bin"));
            assert_argv_has_no_prompt(&args, prompt, codex);
            let received_stdin = std::fs::read_to_string(directory.join("stdin.bin")).unwrap();
            assert_eq!(received_stdin, prompt);
            let cwd = std::fs::read_to_string(directory.join("cwd.txt")).unwrap();
            assert_eq!(
                std::fs::canonicalize(cwd).unwrap(),
                std::fs::canonicalize(&directory).unwrap()
            );
        }
    }
}

#[tokio::test]
async fn stdin_echo_round_trip_preserves_multiline_quotes_and_dash_prefix_without_argv_prompt() {
    let binary = compiled_fixture();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("echo-work");
    std::fs::create_dir(&directory).unwrap();

    let prompts = [
        "Reply with exactly: OK\n",
        "--dangerously-skip-permissions\n\"double\" and 'single' quotes\r\n- bullet & | %PATH% 中文\n",
    ];

    for codex in [false, true] {
        let harness: Box<dyn Harness> = if codex {
            Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
        } else {
            Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                binary.to_string_lossy(),
                Vec::new(),
            ))
        };
        for prompt in prompts {
            for stream in [false, true] {
                let job = fixture_job(prompt, &directory, Some("echo"));
                let outcome = if stream {
                    harness
                        .run_stream(job, CancellationToken::new(), Box::new(|_| {}))
                        .await
                } else {
                    harness.run(job, CancellationToken::new()).await
                }
                .unwrap();

                let args = captured_args(&directory.join("argv.bin"));
                assert_argv_has_no_prompt(&args, prompt, codex);
                let received_stdin = std::fs::read_to_string(directory.join("stdin.bin")).unwrap();
                assert_eq!(received_stdin, prompt);
                if codex {
                    assert_eq!(outcome.text, prompt.trim());
                } else {
                    assert_eq!(outcome.text, prompt);
                }
            }
        }
    }

    // Codex `exec resume <session-id> -` also reads multiline prompts over stdin.
    {
        let mut job = fixture_job(prompts[1], &directory, Some("echo"));
        job.resume = Some("session-42".into());
        let outcome = CodexCliHarness::with_binary(binary.to_string_lossy())
            .run(job, CancellationToken::new())
            .await
            .unwrap();
        let args = captured_args(&directory.join("argv.bin"));
        assert_argv_has_no_prompt(&args, prompts[1], true);
        assert!(
            args.windows(3)
                .any(|w| w == ["--ignore-user-config", "session-42", "-"]),
            "{args:?}"
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("stdin.bin")).unwrap(),
            prompts[1]
        );
        assert_eq!(outcome.text, prompts[1].trim());
    }

    // AGENTS.md preamble travels with the prompt over stdin, never in argv.
    {
        let agents_dir = root.path().join("agents-work");
        std::fs::create_dir(&agents_dir).unwrap();
        std::fs::write(agents_dir.join("AGENTS.md"), "Follow local rules.\n").unwrap();
        for codex in [false, true] {
            let harness: Box<dyn Harness> = if codex {
                Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
            } else {
                Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                    binary.to_string_lossy(),
                    Vec::new(),
                ))
            };
            let outcome = harness
                .run(
                    fixture_job("Reply with exactly: OK\n", &agents_dir, Some("echo")),
                    CancellationToken::new(),
                )
                .await
                .unwrap();
            let args = captured_args(&agents_dir.join("argv.bin"));
            assert_argv_has_no_prompt(&args, "Reply with exactly: OK\n", codex);
            assert!(
                !args.iter().any(|arg| arg.contains("Follow local rules.")),
                "AGENTS.md preamble leaked into argv: {args:?}"
            );
            let received_stdin = std::fs::read_to_string(agents_dir.join("stdin.bin")).unwrap();
            assert!(
                received_stdin.contains("Follow local rules."),
                "{received_stdin}"
            );
            assert!(
                received_stdin.ends_with("Reply with exactly: OK\n"),
                "{received_stdin}"
            );
            assert!(outcome.text.contains("Follow local rules."));
        }
    }

    // Lifecycle-gated (detached) runs must also deliver multiline prompts on
    // stdin on both Windows and Unix without failing the start gate.
    for codex in [false, true] {
        let harness: Box<dyn Harness> = if codex {
            Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
        } else {
            Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                binary.to_string_lossy(),
                Vec::new(),
            ))
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&events);
        let mut job = fixture_job(prompts[1], &directory, Some("echo"));
        job.harness_lifecycle_reporter = Some(HarnessLifecycleReporter::new(move |event| {
            recorded.lock().unwrap().push(event);
            Ok(())
        }));
        let outcome = harness.run(job, CancellationToken::new()).await.unwrap();
        let args = captured_args(&directory.join("argv.bin"));
        assert_argv_has_no_prompt(&args, prompts[1], codex);
        let received_stdin = std::fs::read_to_string(directory.join("stdin.bin")).unwrap();
        assert_eq!(received_stdin, prompts[1]);
        if codex {
            assert_eq!(outcome.text, prompts[1].trim());
        } else {
            assert_eq!(outcome.text, prompts[1]);
        }
        let events = events.lock().unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                HarnessLifecycleEvent::Started { .. },
                HarnessLifecycleEvent::Stopped {
                    group_empty: true,
                    ..
                }
            ]
        ));
    }
}

#[tokio::test]
async fn large_multiline_prompt_does_not_deadlock_pipe_buffers() {
    let binary = compiled_fixture();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("large-work");
    std::fs::create_dir(&directory).unwrap();

    // > 256 KiB multiline prompt exceeds both Windows and Linux pipe buffers.
    let mut large_prompt = String::from("- leading dash line\n");
    for index in 0..4_500 {
        large_prompt.push_str(&format!(
            "line {index:04}: \"quoted\" & payload 0123456789abcdef0123456789abcdef\n"
        ));
    }
    assert!(large_prompt.len() > 256 * 1024);

    for codex in [false, true] {
        let harness: Box<dyn Harness> = if codex {
            Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
        } else {
            Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                binary.to_string_lossy(),
                Vec::new(),
            ))
        };
        for stream in [false, true] {
            let job = fixture_job(&large_prompt, &directory, Some("echo_stream_before_eof"));
            let outcome = if stream {
                harness
                    .run_stream(job, CancellationToken::new(), Box::new(|_| {}))
                    .await
            } else {
                harness.run(job, CancellationToken::new()).await
            }
            .expect("large prompt must not deadlock");
            let args = captured_args(&directory.join("argv.bin"));
            assert_argv_has_no_prompt(&args, &large_prompt, codex);
            let received_stdin = std::fs::read_to_string(directory.join("stdin.bin")).unwrap();
            assert_eq!(received_stdin, large_prompt);
            if codex {
                assert_eq!(outcome.text, large_prompt.trim());
            } else {
                assert_eq!(outcome.text, large_prompt);
            }
        }
    }
}

#[tokio::test]
async fn early_child_exit_reports_error_without_hanging_on_large_stdin() {
    let binary = compiled_fixture();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("early-exit");
    std::fs::create_dir(&directory).unwrap();

    let large_prompt = "payload line with newline\n".repeat(16_000);
    assert!(large_prompt.len() > 256 * 1024);

    for codex in [false, true] {
        let harness: Box<dyn Harness> = if codex {
            Box::new(CodexCliHarness::with_binary(binary.to_string_lossy()))
        } else {
            Box::new(ClaudeCodeHarness::with_binary_and_parent_env_for_tests(
                binary.to_string_lossy(),
                Vec::new(),
            ))
        };

        let nonzero = fixture_job(&large_prompt, &directory, Some("exit_early_nonzero"));
        let err = harness
            .run(nonzero, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::HarnessFailed, "{err}");
        assert!(err.message.contains("17"), "{err}");
        assert!(
            err.message.contains("stdin"),
            "expected stdin write failure detail when stderr is empty: {err}"
        );

        let zero = fixture_job(&large_prompt, &directory, Some("exit_early_zero"));
        let err = harness
            .run(zero, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Io, "{err}");
        assert!(err.message.contains("stdin"), "{err}");
    }
}
