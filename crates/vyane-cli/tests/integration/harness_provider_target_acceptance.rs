//! `--provider`/`--model` targets on a configuration written by
//! `vyane init --detect-harnesses`: endpoint-free providers whose profiles
//! bind a CLI harness. The target keeps its harness, explicit-only harnesses
//! keep their opt-in, `check` agrees with dispatch, and the model a harness
//! reports is recorded without being guessed. A fake `claude` stands in for
//! the real CLI. Windows refuses to pass the harness arguments through a
//! `.cmd` shim, so runs that need the fake to answer are Unix-only; target
//! resolution itself is checked on every platform from the run record.

#![allow(clippy::unwrap_used)]

use crate::common;

use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::Value;

/// The model the fake `claude` reports in its result envelope.
#[cfg(unix)]
const REPORTED_MODEL: &str = "fake-claude-model-1";

const DETECTED_CONFIG: &str = r#"
[providers.claude-code]
base_url = ""
auth_style = "x_api_key"
protocol = "anthropic_messages"
default_model = ""

[providers.grok-build]
base_url = ""
auth_style = "bearer"
protocol = "openai_chat"
default_model = ""

[profiles.claude-code]
provider = "claude-code"
protocol = "anthropic_messages"
harness = "claude-code"
model = ""

[profiles.grok-build]
provider = "grok-build"
protocol = "openai_chat"
harness = "grok-build"
model = ""
"#;

struct Fixture {
    dir: tempfile::TempDir,
    config: PathBuf,
    bin: PathBuf,
    #[cfg(unix)]
    argv: PathBuf,
}

fn fixture() -> Fixture {
    let dir = common::private_tempdir();
    let config = dir.path().join("config.toml");
    fs::write(&config, DETECTED_CONFIG).unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    #[cfg(unix)]
    let argv = dir.path().join("claude-argv.txt");
    #[cfg(unix)]
    install_fake_claude(&bin, &argv);
    Fixture {
        dir,
        config,
        bin,
        #[cfg(unix)]
        argv,
    }
}

/// A `claude` that records its arguments, one per line, and prints one result
/// envelope naming a single model in `modelUsage`.
#[cfg(unix)]
fn install_fake_claude(bin: &Path, argv: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let envelope = format!(
        r#"{{"type":"result","subtype":"success","is_error":false,"result":"fake answer","session_id":"fake-session","modelUsage":{{"{REPORTED_MODEL}":{{"inputTokens":1,"outputTokens":1}}}}}}"#
    );
    let argv = argv.display().to_string();
    assert!(!argv.contains('"') && !argv.contains('\n'));
    let program = bin.join("claude");
    fs::write(
        &program,
        format!(
            "#!/bin/sh\nwhile IFS= read -r _; do :; done\n: > \"{argv}\"\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> \"{argv}\"; done\nprintf '%s\\n' '{envelope}'\n"
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&program).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&program, permissions).unwrap();
}

impl Fixture {
    fn vyane(&self) -> Command {
        let mut command = Command::cargo_bin("vyane").unwrap();
        let mut path = self.bin.as_os_str().to_owned();
        path.push(if cfg!(windows) { ";" } else { ":" });
        if let Some(existing) = std::env::var_os("PATH") {
            path.push(existing);
        }
        command
            .env("PATH", path)
            .env("VYANE_DATA_DIR", self.dir.path().join("data"))
            .env("HOME", self.dir.path().join("home"))
            .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
            .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
            .env_remove("RUST_LOG")
            .current_dir(self.dir.path())
            .timeout(Duration::from_secs(60))
            .arg("--config")
            .arg(&self.config);
        command
    }

    /// The `--json` body of one dispatch, whatever its outcome.
    fn dispatch_json(&self, sugar: &[&str]) -> (Output, Value) {
        let output = self
            .vyane()
            .arg("dispatch")
            .args(sugar)
            .args(["--json", "hello"])
            .output()
            .unwrap();
        let body = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", text(&output)));
        (output, body)
    }

    #[cfg(unix)]
    fn argv(&self) -> String {
        fs::read_to_string(&self.argv).unwrap()
    }
}

fn text(output: &Output) -> String {
    format!(
        "status={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_success(output: &Output) {
    assert!(output.status.success(), "{}", text(output));
}

#[test]
fn provider_and_model_dispatch_through_the_providers_cli_harness() {
    let fixture = fixture();
    let (output, body) = fixture.dispatch_json(&["-p", "claude-code", "-m", "sonnet"]);
    let record = &body["record"];
    // The run record names the harness target on every platform. Before the
    // fix it was a direct-HTTP target that failed on the empty base URL.
    assert_eq!(record["transport"], "cli_wrap", "{body}");
    assert_eq!(record["target"]["harness"], "claude-code", "{body}");
    assert_eq!(record["target"]["model"], "sonnet", "{body}");
    assert!(
        !body.to_string().contains("invalid endpoint base URL"),
        "{body}"
    );
    #[cfg(unix)]
    {
        assert_success(&output);
        assert_eq!(record["status"], "success", "{body}");
        let argv = fixture.argv();
        assert!(argv.contains("--model\nsonnet\n"), "{argv}");
    }
    #[cfg(not(unix))]
    let _ = output;

    // `--target P/M` is the same target; `-p P` alone is the harness default.
    let (_, explicit) = fixture.dispatch_json(&["--target", "claude-code/sonnet"]);
    assert_eq!(explicit["record"]["target"], record["target"]);
    let (_, default) = fixture.dispatch_json(&["-p", "claude-code"]);
    assert_eq!(default["record"]["target"]["harness"], "claude-code");
    assert_eq!(default["record"]["target"]["model"], "");
    assert_eq!(default["record"]["transport"], "cli_wrap");
}

#[cfg(unix)]
#[test]
fn provider_alone_uses_the_harness_default_model_and_records_the_reported_one() {
    let fixture = fixture();
    let (output, body) = fixture.dispatch_json(&["-p", "claude-code"]);
    assert_success(&output);
    let record = &body["record"];
    assert_eq!(record["status"], "success", "{body}");
    assert_eq!(record["target"]["harness"], "claude-code", "{body}");
    assert_eq!(record["target"]["model"], "", "{body}");
    assert_eq!(record["effective_model"], REPORTED_MODEL, "{body}");
    assert!(!fixture.argv().contains("--model"), "{}", fixture.argv());

    let history = fixture.vyane().arg("history").output().unwrap();
    assert_success(&history);
    let history = String::from_utf8_lossy(&history.stdout).into_owned();
    assert!(
        history.contains(&format!("claude-code/(harness default: {REPORTED_MODEL})")),
        "{history}"
    );

    // The same run on `--profile` records the same effective model.
    let (_, profile) = fixture.dispatch_json(&["--profile", "claude-code"]);
    assert_eq!(profile["record"]["target"], record["target"]);
    assert_eq!(profile["record"]["effective_model"], REPORTED_MODEL);
}

#[test]
fn explicit_only_harness_sugar_keeps_the_opt_in_and_names_it() {
    let fixture = fixture();
    for sugar in [
        &["-p", "grok-build", "-m", "grok-model"][..],
        &["-p", "grok-build"],
        &["--profile", "grok-build"],
    ] {
        let output = fixture
            .vyane()
            .arg("dispatch")
            .args(sugar)
            .arg("hello")
            .output()
            .unwrap();
        assert!(!output.status.success(), "{sugar:?}: {}", text(&output));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("explicit-only"), "{sugar:?}: {stderr}");
        assert!(
            stderr.contains("--allow-explicit-harness"),
            "{sugar:?}: {stderr}"
        );
    }
    // The opt-in still refuses --detach for the sugar spelling.
    let output = fixture
        .vyane()
        .args([
            "dispatch",
            "-p",
            "grok-build",
            "-m",
            "grok-model",
            "--allow-explicit-harness",
            "--detach",
            "hello",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output));
}

#[test]
fn check_agrees_with_dispatch_on_models_and_explicit_only_profiles() {
    let fixture = fixture();
    let output = fixture.vyane().args(["check", "--json"]).output().unwrap();
    assert_success(&output);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    for provider in report["providers"].as_array().unwrap() {
        assert_eq!(provider["has_default_model"], false, "{provider}");
    }
    let profiles = report["profiles"].as_array().unwrap();
    let grok = profiles
        .iter()
        .find(|profile| profile["name"] == "grok-build")
        .unwrap();
    assert_eq!(grok["issue"]["code"], "target_unsupported");
    let message = grok["issue"]["message"].as_str().unwrap();
    assert!(message.contains("explicit-only"), "{message}");
    assert!(message.contains("--allow-explicit-harness"), "{message}");
    let claude = profiles
        .iter()
        .find(|profile| profile["name"] == "claude-code")
        .unwrap();
    assert_eq!(claude["status"], "resolvable");

    let output = fixture.vyane().arg("check").output().unwrap();
    assert_success(&output);
    let human = String::from_utf8_lossy(&output.stdout);
    assert!(human.contains("default_model=-"), "{human}");
    assert!(
        human.contains("grok-build/(harness default) via grok-build (openai_chat) [explicit-only"),
        "{human}"
    );
    assert!(
        human.contains(
            "claude-code: claude-code/(harness default) via claude-code (anthropic_messages)\n"
        ),
        "{human}"
    );
}

/// Roundtable turns are direct HTTP calls: a participant on an endpoint-free
/// provider is refused before any turn rather than running a CLI harness.
#[test]
fn roundtable_refuses_a_harness_backed_participant_before_any_turn() {
    let fixture = fixture();
    fs::write(
        &fixture.config,
        format!(
            "{DETECTED_CONFIG}\n[providers.http]\nbase_url = \"https://api.example.invalid/v1\"\nauth_style = \"bearer\"\nprotocol = \"openai_chat\"\n"
        ),
    )
    .unwrap();
    let output = fixture
        .vyane()
        .args([
            "roundtable",
            "ship it",
            "--participants",
            "ada=claude-code/sonnet",
            "--participants",
            "grace=http/model",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("roundtable participants must be direct HTTP"),
        "{stderr}"
    );
    assert!(stderr.contains("participant `ada`"), "{stderr}");
    assert!(
        !fixture
            .dir
            .path()
            .join("data")
            .join("ledger.jsonl")
            .exists(),
        "no turn may run"
    );
}

#[test]
fn provider_without_a_single_bound_harness_fails_as_input_and_names_profile() {
    let fixture = fixture();
    fs::write(
        &fixture.config,
        format!(
            "{DETECTED_CONFIG}\n[providers.bare-cli]\nbase_url = \"\"\nauth_style = \"bearer\"\nprotocol = \"openai_chat\"\n"
        ),
    )
    .unwrap();
    let output = fixture
        .vyane()
        .args(["dispatch", "-p", "bare-cli", "-m", "m", "hello"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--profile"), "{stderr}");
    assert!(!stderr.contains("invalid endpoint base URL"), "{stderr}");
}
