//! Check the endpoint at the child boundary, independently of the receipt.
use super::{invoke, private_tempdir, recorder};
use serde_json::Value;
use std::{fs, path::Path};

const A: &str = "http://127.0.0.1:1/a";
const B: &str = "http://127.0.0.1:2/b";

fn relay(root: &Path, kind: &str, url: &str, options: &str) {
    let protocol = match kind {
        "claude-code" => "anthropic_messages",
        "codex-cli" => "openai_responses",
        _ => "openai_chat",
    };
    let grant = !matches!(kind, "claude-code" | "codex-cli");
    fs::write(
        root.join("config.toml"),
        format!(
            r#"
[providers.relay]
base_url = "{url}"
auth_style = "bearer"
protocol = "{protocol}"
{options}

[profiles.tool]
provider = "relay"
protocol = "cli"
harness = "{kind}"
model = "fixture"
allow_explicit_harness = {grant}
max_sandbox = "read-only"
"#
        ),
    )
    .expect("relay profile");
}

#[test]
fn unrepresentable_endpoints_never_launch_or_record_a_run() {
    let bin = private_tempdir();
    recorder(bin.path());
    let mut violations = Vec::new();
    for flags in [&[][..], &["--allow-explicit-harness"]] {
        for (kind, url, options) in [
            ("opencode", A, ""),
            ("opencode", B, ""),
            ("codebuddy", A, ""),
            ("codebuddy", B, ""),
            ("agy", A, ""),
            ("kimi-code", A, ""),
            ("cursor-cli", A, ""),
            ("opencode", "", "api_key_env = 'MOCK_KEY'"),
            ("codebuddy", "", "extra.headers = { demo = 'fixture' }"),
            ("opencode", A, "env_inject.DEMO_URL = 'base_url'"),
            ("claude-code", "invalid-address", ""),
            ("codex-cli", "http://127.0.0.1:1/a#fragment", ""),
            ("codex-cli", A, "extra.headers = { demo = 'fixture' }"),
        ] {
            let dir = private_tempdir();
            let root = dir.path();
            relay(root, kind, url, options);
            let out = invoke(root, bin.path(), flags);
            let ledger = root.join("data/ledger.jsonl");
            let calls = root.join("argv");
            let case = format!("{kind} {flags:?} {url} {options}");
            eprintln!("reject {case}");
            if out.status.code() != Some(2) || calls.exists() || ledger.exists() {
                let args = fs::read_to_string(calls).unwrap_or_default();
                let row = fs::read_to_string(ledger)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok());
                violations.push(format!(
                    "{case} exit={:?} calls={} address_in_args={} address_in_env={} recorded_provider={}",
                    out.status.code(), args.lines().count(), !url.is_empty() && args.contains(url),
                    root.join("address-in-env").exists(),
                    row.unwrap_or_default()["target"]["provider"]
                ));
                continue;
            }
            let receipt: Value = serde_json::from_slice(&out.stdout).expect("error receipt");
            assert_eq!(receipt["status"], "error", "{case}");
            assert_eq!(receipt["retryable"], false);
            if !receipt["error"]
                .as_str()
                .expect("message")
                .contains("endpoint")
            {
                violations.push(format!("{case} missing endpoint diagnostic"));
            }
            assert!(receipt.get("run_id").is_none());
            assert!(receipt.get("dispatch_run_id").is_none());
            assert!(url.is_empty() || !receipt.to_string().contains(url));
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

#[test]
fn supported_endpoints_reach_the_child_once_and_match_the_record() {
    let bin = private_tempdir();
    recorder(bin.path());
    for flags in [&[][..], &["--allow-explicit-harness"]] {
        for kind in ["claude-code", "codex-cli"] {
            for url in [A, B] {
                let dir = private_tempdir();
                let root = dir.path();
                relay(root, kind, url, "");
                let out = invoke(root, bin.path(), flags);
                assert!(out.status.success(), "{kind} {flags:?} {out:?}");
                let log = fs::read_to_string(root.join("argv")).expect("child argv");
                assert_eq!(log.lines().count(), 1);
                if kind == "claude-code" {
                    assert_eq!(
                        fs::read_to_string(root.join("claude-url")).expect("URL"),
                        url
                    );
                    assert!(!log.contains(url));
                } else {
                    let args: Vec<_> = log.trim_end().split('\t').collect();
                    let config: Vec<_> = args
                        .windows(2)
                        .filter(|p| p[0] == "-c")
                        .map(|p| p[1])
                        .collect();
                    assert_eq!(log.matches(".base_url=").count(), 1);
                    assert!(
                        config.contains(
                            &format!("model_providers.vyane.base_url=\"{url}\"").as_str()
                        )
                    );
                    assert!(config.contains(&"model_providers.vyane.wire_api=\"responses\""));
                    assert!(config.contains(&"model_provider=\"vyane\""));
                }
                let receipt: Value = serde_json::from_slice(&out.stdout).expect("receipt");
                let ledger = fs::read_to_string(root.join("data/ledger.jsonl")).expect("ledger");
                let row: Value = serde_json::from_str(&ledger).expect("one record");
                assert_eq!(receipt["provider"], "relay");
                assert!(!receipt.to_string().contains(url));
                assert!(!ledger.contains(url));
                for record in [&receipt["record"], &row] {
                    assert_eq!(record["target"]["provider"], receipt["provider"]);
                    assert_eq!(record["target"]["harness"], kind);
                    assert_eq!(record["run_id"], receipt["dispatch_run_id"]);
                }
            }
        }
    }
}
