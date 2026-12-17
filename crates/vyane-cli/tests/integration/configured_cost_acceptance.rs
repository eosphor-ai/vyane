#![allow(clippy::unwrap_used)]
//! A configured model rate is stored on the run record.
//! No rate table, an unlisted model, or a run with no usage leaves `cost_usd` unset.
//! A reversed history window is still rejected.

use crate::common;

use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MODEL: &str = "billing-fixture";

fn rates(model: &str) -> String {
    format!(
        r#"
        [cost.models."{model}"]
        input_per_mtok = 1.0
        output_per_mtok = 2.0
        cache_read_per_mtok = 0.1
        reasoning_per_mtok = 8.0
        "#
    )
}

fn config(base_url: &str, rates: &str) -> String {
    format!(
        r#"
        [providers.fixture]
        base_url = "{base_url}"
        auth_style = "bearer"
        protocol = "openai_chat"

        [profiles.test]
        provider = "fixture"
        protocol = "openai_chat"
        harness = "none"
        model = "{MODEL}"
        {rates}
        "#
    )
}

fn body(with_usage: bool) -> Value {
    let mut value = serde_json::json!({
        "model": MODEL,
        "choices": [{
            "message": {"role": "assistant", "content": "billing answer"},
            "finish_reason": "stop"
        }]
    });
    if with_usage {
        value["usage"] = serde_json::json!({
            "prompt_tokens": 1_000,
            "completion_tokens": 1_000,
            "prompt_tokens_details": {"cached_tokens": 900},
            "completion_tokens_details": {"reasoning_tokens": 400}
        });
    }
    value
}

async fn dispatch(rates: &str, with_usage: bool) -> (Value, Value) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body(with_usage)))
        .expect(1)
        .mount(&server)
        .await;

    let dir = common::private_tempdir();
    let config_path = dir.path().join("config.toml");
    fs::write(&config_path, config(&server.uri(), rates)).expect("write config");
    let stdout = Command::cargo_bin("vyane")
        .expect("vyane binary")
        .env("VYANE_DATA_DIR", dir.path())
        .arg("--config")
        .arg(&config_path)
        .args(["dispatch", "billing fixture", "--target", "test", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let output: Value = serde_json::from_slice(&stdout).expect("dispatch json");
    let ledger_text = fs::read_to_string(dir.path().join("ledger.jsonl")).expect("ledger");
    let mut lines = ledger_text.lines();
    let ledger: Value =
        serde_json::from_str(lines.next().expect("ledger row")).expect("ledger json");
    assert!(lines.next().is_none(), "one run writes one ledger row");
    assert_eq!(output["output"], "billing answer");
    assert_eq!(output["record"]["status"], "success");
    assert_eq!(ledger["run_id"], output["record"]["run_id"]);
    (output["record"].clone(), ledger)
}

fn assert_unset(record: &Value, ledger: &Value) {
    assert!(record["cost_usd"].is_null());
    assert!(ledger["cost_usd"].is_null());
}

fn assert_cost(record: &Value, ledger: &Value, expected: f64) {
    for value in [record, ledger] {
        let actual = value["cost_usd"].as_f64().expect("stored cost");
        assert!(
            (actual - expected).abs() < 1e-12,
            "stored {actual}, expected {expected}"
        );
    }
}

fn assert_subset_usage(record: &Value) {
    assert_eq!(record["usage"]["input_tokens"], 1_000);
    assert_eq!(record["usage"]["output_tokens"], 1_000);
    assert_eq!(record["usage"]["cached_input_tokens"], 900);
    assert_eq!(record["usage"]["reasoning_tokens"], 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_rate_is_stored_and_unknown_prices_stay_unset() {
    let (record, ledger) = dispatch(&rates(MODEL), true).await;
    assert_subset_usage(&record);
    // 100*1 + 900*0.1 + 600*2 + 400*8 = 4590 USD per million tokens.
    assert_cost(&record, &ledger, 0.004_59);

    let (record, ledger) = dispatch("", true).await;
    assert_subset_usage(&record);
    assert_unset(&record, &ledger);

    let (record, ledger) = dispatch(&rates("other-model"), true).await;
    assert_subset_usage(&record);
    assert_unset(&record, &ledger);

    let (record, ledger) = dispatch(&rates(MODEL), false).await;
    assert!(record["usage"].is_null());
    assert!(ledger["usage"].is_null());
    assert_unset(&record, &ledger);
}

#[test]
fn reversed_history_window_is_still_rejected() {
    let dir = common::private_tempdir();
    for mode in [Vec::new(), vec!["--stats"]] {
        Command::cargo_bin("vyane")
            .expect("vyane binary")
            .env("VYANE_DATA_DIR", dir.path())
            .args([
                "history",
                "--since",
                "2026-01-02T00:00:00Z",
                "--until",
                "2026-01-01T00:00:00Z",
            ])
            .args(&mode)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "since must not be later than until",
            ));
    }
    assert!(!dir.path().join("ledger.jsonl").exists());
}

#[cfg(unix)]
#[test]
fn cursor_cli_cost_uses_disjoint_input_counts_from_the_final_result() {
    use common::CommandEnvExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    const CACHED: &str = r#"{"type":"result","result":"billing answer","session_id":"final","usage":{"inputTokens":10,"cacheReadTokens":90,"cacheWriteTokens":30,"outputTokens":20,"reasoningTokens":4}}"#;
    const PARTIAL: &str = r#"{"type":"result","result":"billing answer","session_id":"final","usage":{"inputTokens":0,"cacheReadTokens":7}}"#;

    for (stream, final_has_usage) in [(false, true), (true, true), (true, false)] {
        let dir = common::private_tempdir();
        let root = dir.path();
        let cfg =
            config("", &rates(MODEL)).replace(r#"harness = "none""#, r#"harness = "cursor-cli""#);
        fs::write(root.join("config.toml"), cfg).expect("config");
        let child = root.join("cursor-agent");
        let mut script = "#!/bin/sh\nset -eu\n".to_owned();
        if stream {
            script.push_str(
                "printf '%s\\n' '{\"type\":\"result\",\"result\":\"earlier\",\"session_id\":\"old\",\"usage\":{\"inputTokens\":901,\"outputTokens\":902}}'\n",
            );
        }
        let terminal = if final_has_usage { CACHED } else { PARTIAL };
        script.push_str(&format!("printf '%s\\n' '{terminal}'\n"));
        fs::write(&child, script).expect("write fake Cursor CLI");
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).expect("fixture executable");

        let mut command = Command::cargo_bin("vyane").expect("vyane binary");
        command
            .env_clear()
            .preserve_llvm_profile_file()
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("PATH", root)
            .env("VYANE_DATA_DIR", root)
            .current_dir(root)
            .timeout(std::time::Duration::from_secs(15))
            .args([
                "--config",
                "config.toml",
                "dispatch",
                "synthetic",
                "--profile",
                "test",
            ])
            .args(["--sandbox", "read-only", "--allow-explicit-harness"]);
        if stream {
            command.args(["--events", "ndjson"]);
        } else {
            command.arg("--json");
        }
        let output = command.assert().success().get_output().stdout.clone();
        let stdout = String::from_utf8(output).expect("stdout UTF-8");
        let events: Vec<Value> = stdout
            .lines()
            .filter(|_| stream)
            .map(|line| serde_json::from_str(line).expect("NDJSON event"))
            .collect();
        let terminal: Value = if stream {
            events.last().expect("terminal result").clone()
        } else {
            serde_json::from_str(&stdout).expect("dispatch JSON")
        };
        assert_eq!(terminal["native_session_id"], "final");
        assert_eq!(terminal["output"], "billing answer");
        let record = if stream {
            &terminal
        } else {
            &terminal["record"]
        };
        let text = fs::read_to_string(root.join("ledger.jsonl")).expect("ledger");
        let mut lines = text.lines();
        let row: Value = serde_json::from_str(lines.next().expect("ledger row")).expect("row JSON");
        assert!(lines.next().is_none(), "one terminal row");
        assert_eq!(row["run_id"], record["run_id"]);
        assert_eq!(row["usage"], record["usage"]);
        assert_eq!(row["status"], "success");
        assert_eq!(
            events
                .iter()
                .filter(|event| event["type"] == "usage")
                .count(),
            usize::from(stream && final_has_usage)
        );
        if final_has_usage {
            assert_eq!(
                record["usage"],
                serde_json::json!({
                    "input_tokens": 130, "cached_input_tokens": 90,
                    "output_tokens": 20, "reasoning_tokens": 4,
                })
            );
            // Uncached 10 + cache-write 30 at input rate, read 90 at read
            // rate, plus output (16 ordinary + 4 reasoning), each once.
            assert_cost(record, &row, 0.000_113);
        } else {
            assert!(record["usage"].is_null());
            assert_unset(record, &row);
        }
    }
}
