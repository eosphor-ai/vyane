//! Acceptance coverage for `vyane check --probe-harnesses` and
//! `vyane init --detect-harnesses`: fake coding-agent CLIs on a private
//! `PATH` are found by the shared lookup rules, never executed, and the
//! generated configuration passes `vyane check --json` without issues.

#![allow(clippy::unwrap_used)]

use crate::common;
use common::CommandEnvExt as _;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::{Value, json};

/// Static check config with no credential reference, so it is `valid`.
const STATIC_CONFIG: &str = r#"
[providers.example]
base_url = "https://example.invalid/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "sample-model"

[profiles.sample]
provider = "example"
model = "sample-model"
"#;

const PROBED: [&str; 8] = [
    "agy",
    "claude-code",
    "codebuddy",
    "codex-cli",
    "cursor-cli",
    "grok-build",
    "kimi-code",
    "opencode",
];

const DETECTABLE: [&str; 5] = [
    "agy",
    "claude-code",
    "codex-cli",
    "cursor-cli",
    "grok-build",
];

fn vyane(root: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_clear()
        .preserve_llvm_profile_file()
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("PATH", root.join("bin"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("XDG_DATA_HOME", root.join("xdg-data"))
        .env("VYANE_DATA_DIR", root.join("vyane-data"))
        .env("NO_COLOR", "1")
        .current_dir(root)
        .timeout(Duration::from_secs(20));
    command
}

fn run(root: &Path, args: &[&str]) -> Output {
    vyane(root).args(args).output().unwrap()
}

fn stdout(output: &Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn marker(root: &Path) -> PathBuf {
    root.join("harness-invoked")
}

/// True when `value` reads like an absolute POSIX, drive, or UNC path.
fn looks_absolute(value: &str) -> bool {
    let bytes = value.as_bytes();
    value.starts_with('/')
        || value.starts_with("\\\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Walks every string in `value` and every whitespace/quote-separated token
/// of strings, failing on anything shaped like an absolute path.
fn assert_no_absolute_paths(value: &Value, root: &Path) {
    match value {
        Value::String(text) => {
            assert!(
                !text.contains(&root.display().to_string()),
                "fixture root escaped: {text}"
            );
            for token in text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
                assert!(!looks_absolute(token), "absolute path in output: {token}");
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| assert_no_absolute_paths(item, root)),
        Value::Object(map) => map.iter().for_each(|(key, item)| {
            assert!(!looks_absolute(key), "absolute path key: {key}");
            assert_no_absolute_paths(item, root);
        }),
        _ => {}
    }
}

#[cfg(unix)]
fn write_fake_cli(bin: &Path, name: &str, marker: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let path = bin.join(name);
    fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf invoked >> '{}'\nexit 1\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Installs fake CLIs. Returns the harness names that must be reported as
/// available, plus the file `--show-paths` must name for `claude-code`.
///
/// Unix: executable shell scripts for `claude`, `codex`, `cursor-agent`, and
/// a non-executable `grok`.
#[cfg(unix)]
fn install_fake_clis(root: &Path) -> (Vec<&'static str>, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = marker(root);
    for name in ["claude", "codex", "cursor-agent"] {
        write_fake_cli(&bin, name, &marker);
    }
    let grok = bin.join("grok");
    fs::write(&grok, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&grok, fs::Permissions::from_mode(0o644)).unwrap();
    (
        vec!["claude-code", "codex-cli", "cursor-cli"],
        bin.join("claude"),
    )
}

/// Windows: a direct `claude.exe`; a forwarding `codex.cmd` shim to a direct
/// executable; only a PowerShell wrapper for `cursor-agent`; and a
/// non-forwarding `grok.cmd` batch file that would write the marker if run.
#[cfg(windows)]
fn install_fake_clis(root: &Path) -> (Vec<&'static str>, PathBuf) {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = marker(root);
    fs::write(bin.join("claude.exe"), b"fake claude executable").unwrap();
    fs::write(bin.join("codex-real.exe"), b"fake codex executable").unwrap();
    fs::write(bin.join("codex.cmd"), "@\"%~dp0codex-real.exe\" %*\r\n").unwrap();
    fs::write(
        bin.join("cursor-agent.ps1"),
        format!(
            "Set-Content -Path '{}' -Value invoked\r\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(
        bin.join("grok.cmd"),
        format!("@echo off\r\necho invoked>>\"{}\"\r\n", marker.display()),
    )
    .unwrap();
    (vec!["claude-code", "codex-cli"], bin.join("claude.exe"))
}

fn expected_reason(harness: &str) -> Option<&'static str> {
    match (harness, cfg!(windows)) {
        ("claude-code", _) => Some("found"),
        ("codex-cli", false) => Some("found"),
        ("codex-cli", true) => Some("forwarding_shim"),
        ("cursor-cli", false) => Some("found"),
        ("cursor-cli", true) => Some("script_wrapper_only"),
        ("grok-build", false) => Some("not_executable"),
        ("grok-build", true) => Some("batch_wrapper_refused"),
        ("opencode" | "kimi-code" | "codebuddy", _) => Some("not_found"),
        _ => None,
    }
}

fn same_file(left: &str, right: &Path) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(&right.display().to_string())
    } else {
        Path::new(left) == right
    }
}

#[test]
fn check_probe_harnesses_reports_availability_without_paths_or_execution() {
    let root = common::private_tempdir();
    let root = root.path();
    let (available, claude_path) = install_fake_clis(root);
    let config = root.join("config.toml");
    fs::write(&config, STATIC_CONFIG).unwrap();
    let config = config.to_str().unwrap();

    let plain_text = stdout(&run(root, &["--config", config, "check", "--json"]), 0);
    let plain: Value = serde_json::from_str(&plain_text).unwrap();
    assert!(plain.get("harnesses").is_none(), "{plain_text}");

    let probed_text = stdout(
        &run(
            root,
            &["--config", config, "check", "--json", "--probe-harnesses"],
        ),
        0,
    );
    let mut probed: Value = serde_json::from_str(&probed_text).unwrap();
    assert_no_absolute_paths(&probed, root);
    let harnesses = probed
        .as_object_mut()
        .unwrap()
        .remove("harnesses")
        .expect("top-level harnesses object");
    assert_eq!(probed, plain, "the static report is unchanged");

    let harnesses = harnesses.as_object().unwrap();
    let names: Vec<_> = harnesses.keys().map(String::as_str).collect();
    assert_eq!(names, PROBED);
    for (harness, check) in harnesses {
        let keys: Vec<_> = check.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["available", "reason"], "{harness}");
        assert_eq!(
            check["available"],
            json!(available.contains(&harness.as_str())),
            "{harness}: {check}"
        );
        if let Some(reason) = expected_reason(harness) {
            assert_eq!(check["reason"], reason, "{harness}");
        }
    }
    assert_eq!(harnesses["agy"]["available"], false);
    if cfg!(windows) {
        assert_eq!(harnesses["agy"]["reason"], "not_found");
    } else if !cfg!(target_os = "linux") {
        assert_eq!(harnesses["agy"]["reason"], "unsupported_platform");
    }

    let shown: Value = serde_json::from_str(&stdout(
        &run(
            root,
            &[
                "--config",
                config,
                "check",
                "--json",
                "--probe-harnesses",
                "--show-paths",
            ],
        ),
        0,
    ))
    .unwrap();
    let claude = shown["harnesses"]["claude-code"]["path"].as_str().unwrap();
    assert!(same_file(claude, &claude_path), "{claude}");
    assert!(shown["harnesses"]["opencode"].get("path").is_none());
    if cfg!(windows) {
        let target = shown["harnesses"]["codex-cli"]["target"].as_str().unwrap();
        assert!(same_file(target, &root.join("bin").join("codex-real.exe")));
    }

    let human = stdout(&run(root, &["--config", config, "check"]), 0);
    assert!(!human.contains("harness probe:"), "{human}");
    let human = stdout(
        &run(root, &["--config", config, "check", "--probe-harnesses"]),
        0,
    );
    assert!(human.contains("harness probe:\n"), "{human}");
    assert!(
        human.contains("  claude-code: available (found)\n"),
        "{human}"
    );
    assert!(
        human.contains("  opencode: unavailable (not_found)\n"),
        "{human}"
    );
    // The pre-existing "config files:" section names the config path; the
    // probe section itself must not carry any path.
    let probe_section = human.split("harness probe:\n").nth(1).unwrap();
    assert!(
        !probe_section.contains(&root.display().to_string()),
        "{probe_section}"
    );
    assert!(
        probe_section
            .split_whitespace()
            .all(|token| !looks_absolute(token)),
        "{probe_section}"
    );

    let refused = run(root, &["--config", config, "check", "--show-paths"]);
    assert_eq!(refused.status.code(), Some(2));

    assert!(!marker(root).exists(), "a probed CLI was executed");
}

#[test]
fn init_detect_harnesses_dry_run_feeds_a_clean_check() {
    let root = common::private_tempdir();
    let root = root.path();
    let (available, _) = install_fake_clis(root);
    let output = root.join("out").join("config.toml");
    let output_arg = output.to_str().unwrap();

    let text = stdout(
        &run(
            root,
            &[
                "init",
                "--detect-harnesses",
                "--dry-run",
                "--json",
                "--output",
                output_arg,
            ],
        ),
        0,
    );
    let report: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(report["status"], "dry_run");
    assert_eq!(report["providers"], json!(available));
    assert_eq!(report["default_profile"], "default");
    let harnesses = report["harnesses"].as_object().unwrap();
    let names: Vec<_> = harnesses.keys().map(String::as_str).collect();
    assert_eq!(names, DETECTABLE);
    assert_no_absolute_paths(&report["harnesses"], root);
    let toml = report["toml"].as_str().unwrap();
    assert_no_absolute_paths(&report["toml"], root);
    assert!(!toml.contains("api_key_env"), "{toml}");
    assert!(!output.exists(), "dry run wrote a file");
    assert!(!root.join("out").exists(), "dry run created a directory");

    let rendered = root.join("rendered.toml");
    fs::write(&rendered, toml).unwrap();
    let check: Value = serde_json::from_str(&stdout(
        &run(
            root,
            &["--config", rendered.to_str().unwrap(), "check", "--json"],
        ),
        0,
    ))
    .unwrap();
    assert_eq!(check["issues"], json!([]), "{check}");
    for profile in check["profiles"].as_array().unwrap() {
        let name = profile["name"].as_str().unwrap();
        if matches!(name, "default" | "claude-code" | "codex-cli") {
            assert_eq!(profile["status"], "resolvable", "{profile}");
        }
    }
    let profile_names: Vec<_> = check["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|profile| profile["name"].as_str().unwrap().to_owned())
        .collect();
    let mut expected: Vec<String> = available.iter().map(|name| (*name).to_owned()).collect();
    expected.push("default".to_owned());
    expected.sort();
    assert_eq!(profile_names, expected);

    let conflict = run(
        root,
        &[
            "init",
            "--detect-harnesses",
            "--provider",
            "openai",
            "--dry-run",
            "--output",
            output_arg,
        ],
    );
    assert_eq!(conflict.status.code(), Some(2));

    let written = stdout(
        &run(
            root,
            &[
                "init",
                "--detect-harnesses",
                "--json",
                "--output",
                output_arg,
            ],
        ),
        0,
    );
    let written: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(written["status"], "written");
    assert_eq!(fs::read_to_string(&output).unwrap(), toml);
    let again = run(
        root,
        &["init", "--detect-harnesses", "--output", output_arg],
    );
    assert_eq!(again.status.code(), Some(2), "existing file must be kept");
    let forced: Value = serde_json::from_str(&stdout(
        &run(
            root,
            &[
                "init",
                "--detect-harnesses",
                "--force",
                "--json",
                "--output",
                output_arg,
            ],
        ),
        0,
    ))
    .unwrap();
    assert_eq!(forced["overwritten"], true);
    assert!(forced["backup_path"].is_string());

    assert!(!marker(root).exists(), "a detected CLI was executed");
}

#[test]
fn init_detect_harnesses_without_pool_harness_has_no_default_profile() {
    let root = common::private_tempdir();
    let root = root.path();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    #[cfg(unix)]
    write_fake_cli(&bin, "cursor-agent", &marker(root));
    #[cfg(windows)]
    fs::write(bin.join("cursor-agent.exe"), b"fake cursor executable").unwrap();
    let output = root.join("config.toml");
    let output_arg = output.to_str().unwrap();

    let report: Value = serde_json::from_str(&stdout(
        &run(
            root,
            &[
                "init",
                "--detect-harnesses",
                "--dry-run",
                "--json",
                "--output",
                output_arg,
            ],
        ),
        0,
    ))
    .unwrap();
    assert_eq!(report["providers"], json!(["cursor-cli"]));
    assert_eq!(report["default_profile"], Value::Null);
    let toml = report["toml"].as_str().unwrap();
    assert!(toml.contains("[profiles.cursor-cli]"), "{toml}");
    assert!(!toml.contains("[profiles.default]"), "{toml}");

    let named = run(
        root,
        &[
            "init",
            "--detect-harnesses",
            "--default-profile",
            "main",
            "--dry-run",
            "--output",
            output_arg,
        ],
    );
    assert_eq!(named.status.code(), Some(2));
    assert!(!marker(root).exists());
}

#[cfg(windows)]
#[test]
fn windows_check_probe_harnesses_reports_cursor_vendor_launcher_without_paths_by_default() {
    const CURSOR_CMD: &str = concat!(
        "@echo off\r\n",
        "rem cursor-agent-promote-staged\r\n",
        "if exist \"%~dp0versions\\promote-staged.cmd\" call \"%~dp0versions\\promote-staged.cmd\"\r\n",
        "if errorlevel 1 exit /b 1\r\n",
        "@echo off\n",
        "setlocal enabledelayedexpansion\n",
        "set \"CURSOR_INVOKED_AS=%~nx0\"\n",
        "\n",
        "REM Get the directory of this script\n",
        "set \"SCRIPT_DIR=%~dp0\"\n",
        "REM Remove trailing backslash\n",
        "if \"%SCRIPT_DIR:~-1%\"==\"\\\" set \"SCRIPT_DIR=%SCRIPT_DIR:~0,-1%\"\n",
        "\n",
        "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SCRIPT_DIR%\\cursor-agent.ps1\" %*\n",
    );

    let root = common::private_tempdir();
    let root = root.path();
    let bin = root.join("bin");
    let ver = bin.join("versions").join("2026.12.04-3564be9");
    fs::create_dir_all(&ver).unwrap();

    let marker = marker(root);
    let cmd_path = bin.join("cursor-agent.cmd");
    let node_path = ver.join("node.exe");
    fs::write(&cmd_path, CURSOR_CMD).unwrap();
    fs::write(
        bin.join("versions").join("promote-staged.cmd"),
        format!("@echo invoked>\"{}\"\r\n", marker.display()),
    )
    .unwrap();
    fs::write(
        bin.join("cursor-agent.ps1"),
        format!(
            "Set-Content -LiteralPath '{}' -Value invoked\r\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::write(&node_path, b"MZ-fake-cursor-node-binary").unwrap();
    fs::write(ver.join("index.js"), b"// placeholder index.js\n").unwrap();

    let config = root.join("config.toml");
    fs::write(&config, STATIC_CONFIG).unwrap();
    let config = config.to_str().unwrap();

    let probed_text = stdout(
        &run(
            root,
            &["--config", config, "check", "--json", "--probe-harnesses"],
        ),
        0,
    );
    let probed: Value = serde_json::from_str(&probed_text).unwrap();
    assert_no_absolute_paths(&probed, root);
    assert_eq!(
        probed["harnesses"]["cursor-cli"],
        json!({ "available": true, "reason": "vendor_launcher" })
    );

    let shown: Value = serde_json::from_str(&stdout(
        &run(
            root,
            &[
                "--config",
                config,
                "check",
                "--json",
                "--probe-harnesses",
                "--show-paths",
            ],
        ),
        0,
    ))
    .unwrap();
    assert!(same_file(
        shown["harnesses"]["cursor-cli"]["path"].as_str().unwrap(),
        &cmd_path,
    ));
    assert!(same_file(
        shown["harnesses"]["cursor-cli"]["target"].as_str().unwrap(),
        &node_path,
    ));
    assert!(!marker.exists(), "probe must never execute Cursor launcher");
}

#[test]
fn init_detect_harnesses_fails_without_any_usable_cli() {
    let root = common::private_tempdir();
    let root = root.path();
    fs::create_dir_all(root.join("bin")).unwrap();
    let output = root.join("config.toml");
    let failed = run(
        root,
        &[
            "init",
            "--detect-harnesses",
            "--output",
            output.to_str().unwrap(),
        ],
    );
    assert_eq!(failed.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("no supported coding-agent CLI"), "{stderr}");
    assert!(!stderr.contains(&root.display().to_string()), "{stderr}");
    assert!(!output.exists());
}
