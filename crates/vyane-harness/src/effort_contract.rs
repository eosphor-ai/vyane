//! Table-driven contract between [`vyane_core::HarnessCapabilities`] and the
//! adapters: a named harness declares an effort level exactly when its argv
//! builder emits that level as the vendor effort flag.

use std::path::Path;

use vyane_core::{
    ALL_CLI_HARNESSES, Effort, EnvPolicy, GenParams, HarnessJob, HarnessKind, ModelId, Protocol,
    Result, Sandbox,
};

/// `workdir` is an empty private directory so no ambient project
/// instructions are folded into the argv.
fn job(workdir: &Path, sandbox: Sandbox, effort: Option<Effort>) -> HarnessJob {
    HarnessJob {
        prompt: "say hi".into(),
        model: ModelId::new("test-model"),
        protocol: Protocol::OpenaiResponses,
        endpoint: None,
        params: GenParams {
            effort,
            ..GenParams::default()
        },
        workdir: Some(workdir.to_path_buf()),
        sandbox,
        resume: None,
        env: EnvPolicy::scrubbed(),
        timeout: None,
        harness_lifecycle_reporter: None,
    }
}

/// The argv each named adapter builds for `job`, without spawning anything.
fn argv(harness: &str, job: &HarnessJob) -> Result<Vec<String>> {
    match harness {
        "claude-code" => Ok(crate::claude_code::build_argv(job)),
        "codex-cli" => crate::codex_cli::build_argv(job, "last-message.txt", job.protocol),
        "codex-app-server" => {
            crate::codex_app_server::CodexAppServerHarness::new().launch_args_for_tests(job)
        }
        "cursor-cli" => crate::cursor_cli::build_argv(job),
        "grok-build" => crate::grok_build::posix_argv_for_tests(job),
        "kimi-code" => crate::kimi_code::build_argv(job),
        "codebuddy" => crate::codebuddy::build_args(job),
        "opencode" => crate::opencode::build_args(job),
        "agy" => crate::agy::AgyHarness::new()
            .prepare_launch(job)
            .map(|prepared| prepared.vendor_argv),
        other => panic!("named harness {other} has no argv entry in the effort contract"),
    }
}

/// The exact argv pair through which `harness` carries `effort`, if any.
fn effort_flag(harness: &str, effort: Effort) -> Option<[String; 2]> {
    let level = effort.as_str();
    match harness {
        "claude-code" | "agy" => Some(["--effort".into(), level.into()]),
        "codex-cli" | "codex-app-server" => {
            Some(["-c".into(), format!("model_reasoning_effort=\"{level}\"")])
        }
        "grok-build" => Some(["--reasoning-effort".into(), level.into()]),
        _ => None,
    }
}

fn mentions_effort(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg.to_ascii_lowercase().contains("effort"))
}

#[test]
fn declared_effort_levels_match_the_argv_of_every_named_harness() {
    let workdir = tempfile::tempdir().unwrap_or_else(|err| panic!("tempdir: {err}"));
    let workdir = workdir.path();
    for harness in ALL_CLI_HARNESSES {
        let caps = HarnessKind::from(*harness).capabilities();
        let sandbox = caps.supported_sandboxes[0];

        let baseline = argv(harness, &job(workdir, sandbox, None))
            .unwrap_or_else(|err| panic!("{harness} baseline argv: {err}"));
        assert!(!mentions_effort(&baseline), "{harness}: {baseline:?}");

        for effort in Effort::ALL {
            let declared = caps.supports_effort(effort);
            let built = argv(harness, &job(workdir, sandbox, Some(effort)));
            let carried = match (&built, effort_flag(harness, effort)) {
                (Ok(args), Some(flag)) => args.windows(2).any(|pair| pair == flag),
                _ => false,
            };
            assert_eq!(
                declared, carried,
                "{harness} {effort}: declared={declared}, argv={built:?}"
            );
            if !declared && let Ok(args) = &built {
                assert!(
                    !mentions_effort(args),
                    "{harness} {effort} is undeclared but reached argv: {args:?}"
                );
            }
        }
    }
}

#[test]
fn max_effort_reaches_only_claude_code_and_grok_build_argv() {
    let workdir = tempfile::tempdir().unwrap_or_else(|err| panic!("tempdir: {err}"));
    let workdir = workdir.path();
    for harness in ALL_CLI_HARNESSES {
        let caps = HarnessKind::from(*harness).capabilities();
        let built = argv(
            harness,
            &job(workdir, caps.supported_sandboxes[0], Some(Effort::Max)),
        );
        let max_args: Vec<[String; 2]> = built
            .iter()
            .flat_map(|args| args.windows(2))
            .filter(|pair| pair[1] == "max" || pair[1].contains("\"max\""))
            .map(|pair| [pair[0].clone(), pair[1].clone()])
            .collect();
        let expected: Vec<[String; 2]> = match *harness {
            "claude-code" => vec![["--effort".into(), "max".into()]],
            "grok-build" => vec![["--reasoning-effort".into(), "max".into()]],
            _ => Vec::new(),
        };
        assert_eq!(max_args, expected, "{harness}");
    }
}
