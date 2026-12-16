//! Per-invocation fast-mode opt-out through the real dispatch entry point.

use crate::common;
use assert_cmd::Command;
use common::CommandEnvExt as _;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::time::Duration;

fn dispatch(root: &Path) -> Command {
    fs::write(
        root.join("config.toml"),
        r#"
[profiles.review]
provider = "local"
protocol = "openai_responses"
harness = "codex-cli"
model = "review-model"
max_sandbox = "read-only"

[profiles.backup]
provider = "local"
protocol = "openai_responses"
harness = "codex-cli"
model = "backup-model"
failover = ["review"]

[profiles.other]
provider = "local"
protocol = "anthropic_messages"
harness = "claude-code"
model = "other-model"

[providers.direct]
base_url = "http://127.0.0.1:1"
auth_style = "bearer"
protocol = "openai_responses"
default_model = "direct-model"
"#,
    )
    .expect("write config");
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_clear()
        .preserve_llvm_profile_file()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("VYANE_DATA_DIR", root.join("data"))
        .env("PATH", root)
        .current_dir(root)
        .timeout(Duration::from_secs(15))
        .args(["--config", "config.toml", "dispatch", "check"]);
    command
}

#[cfg(unix)]
#[test]
fn only_explicit_false_reaches_native_argv_including_stream_and_resume() {
    use std::os::unix::fs::PermissionsExt as _;

    for (disable, extra) in [
        (false, &["--json", "--label", "fast=false"][..]),
        (true, &["--json"][..]),
        (true, &["--stream", "--allow-explicit-harness"][..]),
        (true, &["--events", "ndjson", "--resume", "thread-1"][..]),
    ] {
        let dir = common::private_tempdir();
        let root = dir.path();
        let codex = root.join("codex");
        fs::write(
            &codex,
            r#"#!/bin/sh
printf '%s\n' "$@" >> argv
IFS= read -r task || :
[ "$task" = check ] || exit 41
while [ "$1" != "-o" ]; do shift || exit 42; done
printf 'ok' > "$2"
printf '%s\n' '{"type":"thread.started","thread_id":"thread-1"}' \
  '{"type":"item.completed","item":{"id":"msg","type":"agent_message","text":"ok"}}' \
  '{"type":"turn.completed","usage":{"input_tokens":2,"output_tokens":1}}'
"#,
        )
        .expect("write fake codex");
        fs::set_permissions(codex, fs::Permissions::from_mode(0o700)).expect("executable");
        let mut command = dispatch(root);
        command.args([
            "--profile",
            "review",
            "--sandbox",
            "read-only",
            "--effort",
            "high",
        ]);
        if disable {
            command.args(["--fast", "false"]);
        }
        command.args(extra).assert().success();

        let capture = fs::read_to_string(root.join("argv")).expect("fake codex received argv");
        let argv: Vec<_> = capture.lines().collect();
        let count = |arg: &str| argv.iter().filter(|a| **a == arg).count();
        assert_eq!(count("exec"), 1);
        assert_eq!(count("resume"), usize::from(extra.contains(&"--resume")));
        assert_eq!(count("--disable"), usize::from(disable));
        assert_eq!(count("fast_mode"), usize::from(disable));
        assert_eq!(count("--enable"), 0);
        let global = &argv[..argv.iter().position(|a| *a == "exec").expect("exec")];
        assert_eq!(
            global.windows(2).any(|a| a == ["--disable", "fast_mode"]),
            disable
        );
        assert!(global.windows(2).any(|a| a == ["--sandbox", "read-only"]));
        assert!(global.windows(2).any(|a| a == ["--model", "review-model"]));
        assert!(
            global
                .windows(2)
                .any(|a| a == ["-c", r#"model_reasoning_effort="high""#])
        );
        assert!(argv.contains(&"--ignore-user-config"));
        assert_eq!(argv.last(), Some(&"-"));
    }
}

#[test]
fn rejects_unsupported_fast_requests_before_dispatch_or_detach() {
    for (flags, message) in [
        (
            &["--profile", "review", "--fast", "true"][..],
            "--fast true",
        ),
        (
            &["--profile", "other", "--fast", "false"][..],
            "single codex-cli",
        ),
        (&["-p", "direct", "--fast", "false"][..], "single codex-cli"),
        (
            &["--harness", "codex-app-server", "--fast", "false"][..],
            "not supported",
        ),
        (
            &["--target", "backup", "--fast", "false"][..],
            "without failover",
        ),
        (
            &["--target", "auto", "--fast", "false"][..],
            "--target auto",
        ),
        (
            &["--profile", "review", "--fast", "false", "--detach"][..],
            "--detach",
        ),
        (
            &[
                "--profile",
                "review",
                "--fast",
                "false",
                "--sandbox",
                "write",
            ][..],
            "max_sandbox",
        ),
    ] {
        let dir = common::private_tempdir();
        let root = dir.path();
        let mut cmd = dispatch(root);
        cmd.args(flags);
        if !flags.contains(&"--detach") {
            cmd.args(["--events", "ndjson"]);
        }
        let out = cmd.assert().code(2);
        let stderr = String::from_utf8_lossy(&out.get_output().stderr);
        assert!(stderr.contains(message), "{flags:?}: {stderr}");
        if !flags.contains(&"--detach") {
            let event: Value = serde_json::from_slice(&out.get_output().stdout).expect("one event");
            assert_eq!(event["type"], "error");
            assert_eq!(event["exit_code"], 2);
        }
        assert!(!root.join("data").exists());
    }
}

#[test]
fn fast_requires_a_boolean_and_keeps_selectors_mutually_exclusive() {
    for flags in [
        &["--fast"][..],
        &["--fast", "off"][..],
        &["--fast", "false", "-p", "local"][..],
    ] {
        let dir = common::private_tempdir();
        dispatch(dir.path())
            .args(["--profile", "review"])
            .args(flags)
            .assert()
            .code(2);
        assert!(!dir.path().join("data").exists());
    }
}
