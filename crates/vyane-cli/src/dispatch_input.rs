//! Task text and target selection for `vyane dispatch` and `vyane broadcast`.
//!
//! The task comes from the `TASK` argument or, when that is omitted or `-`,
//! from standard input. Standard input is read only when it is not a
//! terminal, at most [`MAX_STDIN_TASK_BYTES`] plus one byte, and must be valid
//! UTF-8. Every failure here is an input error (exit 2) whose message names
//! neither a path nor any of the bytes that were read.
//!
//! `--provider`/`--model` and `--profile` are spellings of an explicit
//! `--target` selector; [`TargetSelection::selector`] turns them into the exact
//! string `--target` would have taken, so everything after it is shared.

use std::fmt;
use std::io::{IsTerminal as _, Read};

use anyhow::{Result, anyhow};
use vyane_service::RequestTargetOverrides;

use crate::app::LoadedConfig;

/// Largest task accepted on standard input, in bytes. This is the same bound
/// the MCP `vyane_dispatch` and `vyane_broadcast` tools apply to their `task`
/// argument (the workflow prompt budget).
pub(crate) const MAX_STDIN_TASK_BYTES: usize = vyane_workflow::WORKFLOW_PLAN_MAX_PROMPT_BYTES;

/// Why a task could not be taken from standard input.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TaskInputError {
    /// No `TASK` argument and standard input is a terminal: there is nothing
    /// to read without waiting for someone to type.
    Terminal,
    /// Standard input was empty or held only whitespace.
    Empty,
    /// Standard input held more than the limit.
    TooLarge(usize),
    /// Standard input was not valid UTF-8.
    NotUtf8,
    /// Reading standard input failed.
    Read(std::io::ErrorKind),
}

impl fmt::Display for TaskInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Terminal => f.write_str(
                "no task given: pass TASK as an argument or pipe it on standard input (standard input is a terminal)",
            ),
            Self::Empty => f.write_str("the task read from standard input is empty"),
            Self::TooLarge(limit) => {
                write!(f, "the task read from standard input exceeds {limit} bytes")
            }
            Self::NotUtf8 => f.write_str("the task read from standard input is not valid UTF-8"),
            Self::Read(kind) => write!(f, "could not read the task from standard input: {kind}"),
        }
    }
}

/// Return the task text: the `TASK` argument as given, or standard input when
/// the argument is omitted or `-`.
pub(crate) fn resolve_task(argument: Option<String>) -> Result<String, TaskInputError> {
    match argument {
        Some(task) if task != "-" => Ok(task),
        _ => {
            let stdin = std::io::stdin();
            let is_terminal = stdin.is_terminal();
            read_task(stdin.lock(), is_terminal, MAX_STDIN_TASK_BYTES)
        }
    }
}

/// Read one task from `reader`. A terminal is refused before any read, so the
/// command never waits for typed input. At most `limit + 1` bytes are read.
fn read_task(reader: impl Read, is_terminal: bool, limit: usize) -> Result<String, TaskInputError> {
    if is_terminal {
        return Err(TaskInputError::Terminal);
    }
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|error| TaskInputError::Read(error.kind()))?;
    if bytes.len() > limit {
        return Err(TaskInputError::TooLarge(limit));
    }
    let text = String::from_utf8(bytes).map_err(|_| TaskInputError::NotUtf8)?;
    if text.trim().is_empty() {
        return Err(TaskInputError::Empty);
    }
    Ok(text)
}

/// The target a single dispatch names, in whichever spelling was used. The
/// parser makes the spellings mutually exclusive and requires one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetSelection {
    /// `--target TARGET`, used verbatim.
    Target(String),
    /// `--provider P [--model M]`.
    Provider {
        provider: String,
        model: Option<String>,
    },
    /// `--profile NAME`.
    Profile(String),
    /// Standalone `--harness HARNESS [--model M]` without `--target`/`--provider`/`--profile`.
    HarnessOnly,
}

impl TargetSelection {
    /// Build the selection and per-request `--harness` / `--model` overrides
    /// from the parsed CLI flags.
    pub(crate) fn from_flags(
        target: Option<&str>,
        provider: Option<&str>,
        model: Option<&str>,
        profile: Option<&str>,
        harness: Option<&str>,
    ) -> Result<(Self, RequestTargetOverrides)> {
        if harness.is_some_and(|h| h.trim().is_empty()) {
            return Err(anyhow!("--harness must not be empty"));
        }
        match (target, provider, profile) {
            (Some(target), None, None) if model.is_none() => Ok((
                Self::Target(target.to_owned()),
                RequestTargetOverrides {
                    harness: harness.map(str::to_owned),
                    model: None,
                },
            )),
            (None, Some(provider), None) => {
                if provider.trim().is_empty() {
                    return Err(anyhow!("--provider must not be empty"));
                }
                if provider.contains('/') {
                    return Err(anyhow!(
                        "--provider takes a provider id without `/`; pass the model with --model"
                    ));
                }
                if model.is_some_and(|model| model.trim().is_empty()) {
                    return Err(anyhow!("--model must not be empty"));
                }
                Ok((
                    Self::Provider {
                        provider: provider.to_owned(),
                        model: model.map(str::to_owned),
                    },
                    RequestTargetOverrides {
                        harness: harness.map(str::to_owned),
                        model: None,
                    },
                ))
            }
            (None, None, Some(profile)) => {
                if profile.trim().is_empty() {
                    return Err(anyhow!("--profile must not be empty"));
                }
                if model.is_some_and(|model| model.trim().is_empty()) {
                    return Err(anyhow!("--model must not be empty"));
                }
                Ok((
                    Self::Profile(profile.to_owned()),
                    RequestTargetOverrides {
                        harness: harness.map(str::to_owned),
                        model: model.map(str::to_owned),
                    },
                ))
            }
            (None, None, None) if harness.is_some() => {
                if model.is_some_and(|model| model.trim().is_empty()) {
                    return Err(anyhow!("--model must not be empty"));
                }
                Ok((
                    Self::HarnessOnly,
                    RequestTargetOverrides {
                        harness: harness.map(str::to_owned),
                        model: model.map(str::to_owned),
                    },
                ))
            }
            _ => Err(anyhow!(
                "pass one of --target, --provider, --profile, or --harness"
            )),
        }
    }

    /// Whether this selection asks for automatic routing (`--target auto` or
    /// `--provider auto` without `--model`). Matches the existing `--target`
    /// check, which ignores surrounding whitespace and case.
    pub(crate) fn is_auto(&self) -> bool {
        match self {
            Self::Target(target) => target.trim().eq_ignore_ascii_case("auto"),
            Self::Provider {
                provider,
                model: None,
            } => provider.eq_ignore_ascii_case("auto"),
            Self::Provider { .. } | Self::Profile(_) | Self::HarnessOnly => false,
        }
    }

    /// The selector string `--target` would carry for this selection.
    pub(crate) fn selector(&self, loaded: &LoadedConfig) -> Result<String> {
        match self {
            Self::Target(target) => Ok(target.clone()),
            Self::Profile(profile) => Ok(format!("profile:{profile}")),
            Self::HarnessOnly => Ok(String::new()),
            Self::Provider {
                provider,
                model: Some(model),
            } => Ok(provider_model_selector(provider, model)),
            Self::Provider {
                provider,
                model: None,
            } if provider.eq_ignore_ascii_case("auto") => Ok("auto".to_owned()),
            Self::Provider {
                provider,
                model: None,
            } => {
                let configured = loaded.config.providers.get(provider)?;
                let model = configured
                    .default_model
                    .as_ref()
                    .map(|model| model.as_str().trim())
                    .filter(|model| !model.is_empty());
                match model {
                    Some(model) => Ok(provider_model_selector(provider, model)),
                    // A provider without an HTTP endpoint runs through a CLI
                    // harness, which picks its own default model.
                    None if vyane_service::harness_backed_provider(&loaded.config, provider) => {
                        Ok(format!("target:{provider}/"))
                    }
                    None => Err(anyhow!(
                        "provider `{provider}` has no default_model; pass the model with --model"
                    )),
                }
            }
        }
    }
}

fn provider_model_selector(provider: &str, model: &str) -> String {
    if provider.starts_with("profile:") || provider.starts_with("target:") {
        format!("target:{provider}/{model}")
    } else {
        format!("{provider}/{model}")
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Command};

    /// A reader that fails the test if anything reads from it.
    struct Untouchable;

    impl Read for Untouchable {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            panic!("a terminal must be refused before any read");
        }
    }

    /// Counts the bytes handed out of an endless source.
    struct Endless {
        served: u64,
    }

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(b'x');
            self.served += buf.len() as u64;
            Ok(buf.len())
        }
    }

    #[test]
    fn argument_task_is_used_verbatim_without_touching_stdin() {
        assert_eq!(resolve_task(Some("hello".into())), Ok("hello".into()));
        // An empty argument keeps today's behavior: it is passed through.
        assert_eq!(resolve_task(Some(String::new())), Ok(String::new()));
    }

    #[test]
    fn terminal_stdin_is_refused_before_reading() {
        assert_eq!(
            read_task(Untouchable, true, 16),
            Err(TaskInputError::Terminal)
        );
    }

    #[test]
    fn piped_stdin_is_read_verbatim() {
        assert_eq!(
            read_task(Cursor::new("fix the parser\n"), false, 64),
            Ok("fix the parser\n".into())
        );
        let unicode = "修复解析器 ✓";
        assert_eq!(
            read_task(Cursor::new(unicode), false, unicode.len()),
            Ok(unicode.into())
        );
    }

    #[test]
    fn empty_or_blank_stdin_is_refused() {
        for input in ["", " \n\t\r\n"] {
            assert_eq!(
                read_task(Cursor::new(input), false, 64),
                Err(TaskInputError::Empty)
            );
        }
    }

    #[test]
    fn stdin_over_the_limit_is_refused_after_reading_one_extra_byte() {
        assert_eq!(read_task(Cursor::new("abcd"), false, 4), Ok("abcd".into()));
        assert_eq!(
            read_task(Cursor::new("abcde"), false, 4),
            Err(TaskInputError::TooLarge(4))
        );
        let mut endless = Endless { served: 0 };
        assert_eq!(
            read_task(&mut endless, false, 1024),
            Err(TaskInputError::TooLarge(1024))
        );
        assert!(
            endless.served <= 1025,
            "read {} bytes from an endless source",
            endless.served
        );
    }

    #[test]
    fn invalid_utf8_stdin_is_refused_without_echoing_it() {
        let error = read_task(Cursor::new(b"ok \xff\xfe SECRET".to_vec()), false, 64)
            .expect_err("invalid UTF-8 must be refused");
        assert_eq!(error, TaskInputError::NotUtf8);
        assert!(!error.to_string().contains("SECRET"));
    }

    #[test]
    fn stdin_limit_matches_the_mcp_execution_task_bound() {
        assert_eq!(MAX_STDIN_TASK_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn selections_map_to_the_target_selector_they_stand_for() {
        let provider = |provider: &str, model: Option<&str>| TargetSelection::Provider {
            provider: provider.into(),
            model: model.map(Into::into),
        };
        assert_eq!(
            provider_model_selector("relay", "big/model"),
            "relay/big/model"
        );
        assert_eq!(
            provider_model_selector("profile:relay", "m"),
            "target:profile:relay/m"
        );
        assert!(provider("auto", None).is_auto());
        assert!(provider("AUTO", None).is_auto());
        assert!(!provider("auto", Some("m")).is_auto());
        assert!(TargetSelection::Target(" auto ".into()).is_auto());
        assert!(!TargetSelection::Profile("auto".into()).is_auto());
    }

    #[test]
    fn invalid_sugar_values_are_input_errors() {
        for (provider, model) in [("", None), ("a/b", None), ("relay", Some(" "))] {
            assert!(
                TargetSelection::from_flags(None, Some(provider), model, None, None).is_err(),
                "{provider:?} {model:?}"
            );
        }
        assert!(TargetSelection::from_flags(None, None, None, Some(""), None).is_err());
        assert!(TargetSelection::from_flags(None, None, None, None, None).is_err());
        assert!(TargetSelection::from_flags(None, None, Some(" "), Some("p"), None).is_err());
        assert!(TargetSelection::from_flags(None, None, None, Some("p"), Some(" ")).is_err());
    }

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("vyane").chain(args.iter().copied()))
    }

    #[test]
    fn dispatch_short_flags_and_target_sugar_parse() {
        let cli = parse(&[
            "dispatch", "-p", "relay", "-m", "model", "-w", "work", "-t", "30",
        ])
        .expect("short flags parse");
        let Command::Dispatch(args) = cli.command else {
            panic!("expected dispatch");
        };
        assert_eq!(args.task, None);
        assert_eq!(args.target, None);
        assert_eq!(args.provider.as_deref(), Some("relay"));
        assert_eq!(args.model.as_deref(), Some("model"));
        assert_eq!(args.workdir.as_deref(), Some(std::path::Path::new("work")));
        assert_eq!(args.timeout, Some(30));

        let cli = parse(&["dispatch", "--profile", "review", "-"]).expect("profile parses");
        let Command::Dispatch(args) = cli.command else {
            panic!("expected dispatch");
        };
        assert_eq!(args.profile.as_deref(), Some("review"));
        assert_eq!(args.task.as_deref(), Some("-"));
    }

    #[test]
    fn dispatch_target_spellings_are_mutually_exclusive_and_one_is_required() {
        for args in [
            &["dispatch", "--target", "a", "-p", "b", "task"][..],
            &["dispatch", "--target", "a", "--profile", "b", "task"],
            &["dispatch", "--target", "a", "-m", "b", "task"],
            &["dispatch", "-p", "a", "--profile", "b", "task"],
            &["dispatch", "-m", "b", "task"],
            &["dispatch", "task"],
        ] {
            let error = parse(args).expect_err("must be rejected by the parser");
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }

        // `--profile` now collaborates with `--harness` and `-m/--model`, and
        // standalone `--harness` is also accepted.
        let with_overrides = parse(&[
            "dispatch",
            "--profile",
            "review-ro",
            "--harness",
            "agy",
            "-m",
            "gemini-review",
            "task",
        ])
        .expect("profile + harness + model must parse");
        let Command::Dispatch(args) = with_overrides.command else {
            panic!("expected dispatch");
        };
        assert_eq!(args.profile.as_deref(), Some("review-ro"));
        assert_eq!(args.harness.as_deref(), Some("agy"));
        assert_eq!(args.model.as_deref(), Some("gemini-review"));
        assert_eq!(args.sandbox, None);
    }

    #[test]
    fn broadcast_takes_stdin_task_and_short_flags() {
        let cli = parse(&["broadcast", "--targets", "a,b", "-w", "work", "-t", "5"])
            .expect("broadcast parses");
        let Command::Broadcast(args) = cli.command else {
            panic!("expected broadcast");
        };
        assert_eq!(args.task, None);
        assert_eq!(args.workdir.as_deref(), Some(std::path::Path::new("work")));
        assert_eq!(args.timeout, Some(5));
    }
}
