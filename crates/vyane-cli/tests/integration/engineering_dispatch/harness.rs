//! Exercise the real CLI and record what reached the child, without a vendor installation.
use super::{Fixture, JOB, private_tempdir};
use serde_json::Value;
use std::{fs, path::Path, process::Command};
use vyane_core::{Effort, EnvPolicy, GenParams, HarnessJob, ModelId, Protocol, Sandbox};

mod endpoint;

// A native binary keeps arguments intact on Windows too. No shell, launcher
// shim, network or credentials are involved.
fn recorder(root: &Path) {
    let source = root.join("recorder.rs");
    fs::write(&source, r##"
use std::{env, fs::OpenOptions, io::{Read, Write}};
fn main() {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let mut log = OpenOptions::new().create(true).append(true).open("argv").unwrap();
    writeln!(log, "{}", args.join("\t")).unwrap();
    if let Ok(url) = env::var("ANTHROPIC_BASE_URL") {
        std::fs::write("claude-url", url).unwrap();
    }
    // In this isolated child, log only the presence of a fixture URL.
    if env::vars_os().any(|(_, v)| v.to_string_lossy().contains("http://127.0.0.1:")) {
        std::fs::write("address-in-env", "yes").unwrap();
    }
    if args[0] == "--ask-for-approval" {
        std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
        let path = args.windows(2).find(|a| a[0] == "-o").unwrap();
        std::fs::write(&path[1], "done").unwrap();
        println!("{}", r#"{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}"#);
    } else if args[0] == "run" {
        println!("{}", r#"{"type":"text","part":{"text":"done"}}"#);
    } else {
        if args[0] == "-p" && args[1] == "--output-format" {
            std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
        }
        println!("{}", r#"{"type":"result","subtype":"success","result":"done","modelUsage":{"reported":{}}}"#);
    }
}
"##).expect("recorder source");
    let exe = root.join(format!("recorder{}", std::env::consts::EXE_SUFFIX));
    let status = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .current_dir(root)
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .status()
        .expect("compile recorder");
    assert!(status.success());
    for name in [
        "claude",
        "codex",
        "codebuddy",
        "opencode",
        "agy",
        "kimi",
        "cursor-agent",
    ] {
        fs::hard_link(
            &exe,
            root.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)),
        )
        .expect("fake executable");
    }
}

fn profile(root: &Path, harness: &str, settings: &str) {
    let grant = harness != "claude-code";
    fs::write(
        root.join("config.toml"),
        format!(
            r#"
[profiles.tool]
provider = "local"
protocol = "cli"
harness = "{harness}"
model = "fixture"
allow_explicit_harness = {grant}
max_sandbox = "read-only"
[profiles.tool.params]
{settings}
"#
        ),
    )
    .expect("profile");
}

fn invoke(root: &Path, bin: &Path, flags: &[&str]) -> std::process::Output {
    Fixture::isolated_command(root)
        .env("PATH", bin)
        .env("TEMP", root)
        .env("TMP", root)
        .env("TMPDIR", root)
        // Stop even an unpatched build before the Windows sandbox probe.
        .env("VYANE_AGY_AC_ROOT", "invalid-relative-root")
        .env("VYANE_AGY_STATE_DIR", root.join("state"))
        .args(["check", "--profile", "tool", "-w", "."])
        .args(JOB)
        .args(flags)
        .output()
        .expect("engineering dispatch")
}

#[test]
fn overrides_are_refused_before_any_child_or_run() {
    let bin = private_tempdir();
    recorder(bin.path());
    let mut violations = Vec::new();
    for explicit in [&[][..], &["--allow-explicit-harness"]] {
        for (kind, params, effort) in [
            ("agy", "extra.effort = 'low'", true),
            ("agy", "extra.reasoning_effort = 'low'", true),
            (
                "agy",
                "extra.effort = 'high'\nextra.reasoning_effort = 'low'",
                true,
            ),
            ("opencode", "extra.session = 'fixture'", false),
            ("opencode", "extra.continue = true", false),
            ("opencode", "extra.provider = 'other'", false),
            ("opencode", "extra.model = 'other'", false),
            ("opencode", "effort = 'low'", false),
            ("codebuddy", "extra.fallback_model = 'other'", false),
            ("codebuddy", "extra.fallback-model = 'other'", false),
            ("codebuddy", "extra.effort = 'low'", false),
            ("claude-code", "extra.resume = 'fixture'", true),
            ("claude-code", "extra.reasoning_effort = 'low'", true),
        ] {
            eprintln!("reject {kind} {params:?} {explicit:?}");
            let dir = private_tempdir();
            let root = dir.path();
            profile(root, kind, params);
            let level = if effort {
                &["--effort", "high"][..]
            } else {
                &[]
            };
            let out = invoke(root, bin.path(), &[explicit, level].concat());
            let ledger = root.join("data/ledger.jsonl").exists();
            let argv = fs::read_to_string(root.join("argv")).unwrap_or_default();
            if out.status.code() != Some(2) || !argv.is_empty() || ledger {
                violations.push(format!(
                    "{kind} {params:?} {explicit:?} exit={:?} ledger={ledger} argv={argv:?}",
                    out.status.code()
                ));
                continue;
            }
            let receipt: Value = serde_json::from_slice(&out.stdout).expect("error receipt");
            assert_eq!(receipt["status"], "error");
            assert!(
                receipt["error"]
                    .as_str()
                    .expect("message")
                    .contains("engineering dispatch"),
                "{receipt}"
            );
            assert_eq!(receipt["retryable"], false);
            assert!(receipt.get("run_id").is_none());
            assert!(receipt.get("dispatch_run_id").is_none());
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

#[test]
fn one_launch_matches_the_record_and_keeps_observations_separate() {
    let bin = private_tempdir();
    recorder(bin.path());
    for explicit in [&[][..], &["--allow-explicit-harness"]] {
        for kind in ["opencode", "codebuddy", "claude-code"] {
            eprintln!("launch {kind} {explicit:?}");
            let dir = private_tempdir();
            let root = dir.path();
            let with_effort = kind == "claude-code";
            profile(root, kind, if with_effort { "effort = 'low'" } else { "" });
            let level = if with_effort {
                &["--effort", "high"][..]
            } else {
                &[]
            };
            let out = invoke(root, bin.path(), &[explicit, level].concat());
            assert!(out.status.success(), "{kind} {out:?}");
            let receipt: Value = serde_json::from_slice(&out.stdout).expect("receipt");
            let log = fs::read_to_string(root.join("argv")).expect("argv");
            assert_eq!(log.lines().count(), 1);
            let args: Vec<_> = log.trim_end().split('\t').collect();
            let values = |flag: &str| {
                args.windows(2)
                    .filter(|a| a[0] == flag)
                    .map(|a| a[1])
                    .collect::<Vec<_>>()
            };
            assert_eq!(values("--model"), ["fixture"]);
            assert!(!args.iter().any(|a| matches!(
                *a,
                "--session" | "--resume" | "--fallback-model" | "--continue"
            )));
            let expected = with_effort.then_some("high");
            assert_eq!(values("--effort"), expected.into_iter().collect::<Vec<_>>());
            let ledger = fs::read_to_string(root.join("data/ledger.jsonl")).expect("ledger");
            let row: Value = serde_json::from_str(&ledger).expect("one record");
            assert_eq!(receipt["model"], "fixture");
            assert_eq!(receipt["provider"], "local");
            assert_eq!(receipt["requested_model"], receipt["model"]);
            assert_eq!(receipt["requested_effort"].as_str(), expected);
            assert!(receipt.get("observed_effort").is_none());
            assert_eq!(
                receipt["observed_model"].as_str(),
                with_effort.then_some("reported")
            );
            for record in [&receipt["record"], &row] {
                assert_eq!(record["target"]["provider"], "local");
                assert_eq!(record["run_id"], receipt["dispatch_run_id"]);
                assert_eq!(record["target"]["model"], receipt["model"]);
                assert_eq!(record["effective_model"], receipt["observed_model"]);
                assert_eq!(
                    record["labels"]["routing.applied_effort"].as_str(),
                    expected
                );
            }
        }
    }
}

#[test]
fn agy_structured_job_builds_one_model_and_effort_without_launching() {
    let root = private_tempdir();
    let job = HarnessJob {
        prompt: "check".into(),
        model: ModelId::new("fixture"),
        protocol: Protocol::Gemini,
        endpoint: None,
        params: GenParams {
            effort: Some(Effort::High),
            ..Default::default()
        },
        workdir: Some(root.path().into()),
        sandbox: Sandbox::ReadOnly,
        resume: None,
        env: EnvPolicy::scrubbed(),
        timeout: None,
        harness_lifecycle_reporter: None,
    };
    let adapter = vyane_harness::AgyHarness::with_binary("fixture");
    let launch = adapter.prepare_launch(&job).expect("prepare only");
    let args = &launch.vendor_argv;
    assert_eq!(args.iter().filter(|a| *a == "--model").count(), 1);
    assert_eq!(args.iter().filter(|a| *a == "--effort").count(), 1);
    assert!(
        args.windows(4)
            .any(|a| a == ["--model", "fixture", "--effort", "high"])
    );
    assert!(!args.iter().any(|a| a == "--conversation"));
    // Probe the native constructor in isolation. The engineering entry point
    // must reject these combinations before the adapter gets either alias.
    let mut raw = job;
    for alias in ["effort", "reasoning_effort"] {
        raw.params.extra.clear();
        raw.params.extra.insert(alias.into(), Value::from("low"));
        if let Ok(plan) = adapter.prepare_launch(&raw) {
            let pair = plan.vendor_argv.windows(2).find(|p| p[0] == "--effort");
            eprintln!("native constructor only: {alias}=low typed=high argv={pair:?}");
        }
    }
}
