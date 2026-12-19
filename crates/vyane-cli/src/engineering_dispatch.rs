//! Synchronous engineering dispatch compatibility. Keep native parsing,
//! planning and execution authoritative. Annotations never grant capabilities.
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use clap::Args;
use serde_json::json;
use vyane_config::ResolvedConfig;
use vyane_core::{
    APPLIED_EFFORT_LABEL, AdapterTransport, AuthStyle, BoundTarget, Effort, GenParams, Protocol,
    RunStatus, Sandbox, TaskSpec,
};
use vyane_kernel::DispatchOutcome;
use vyane_service::DispatchPlan;

use crate::cli::{DispatchArgs, SandboxArg};

pub(crate) const DEFAULT_TIMEOUT_S: u64 = 3600;

#[derive(Debug, Args, Default, PartialEq)]
pub(crate) struct EngineeringArgs {
    #[arg(long, hide = true, value_parser = ["developer", "reviewer", "researcher", "tester"], ignore_case = true)]
    role: Option<String>,
    #[arg(long, hide = true, aliases = card_alias())]
    card: Option<String>,
    #[arg(long, hide = true, value_parser = ["first", "increment"])]
    round_kind: Option<String>,
    #[arg(long, hide = true, alias = "test-scope-requested", value_parser = ["full", "targeted", "none"])]
    test_scope: Option<String>,
    #[arg(long, hide = true, value_parser = ["none", "probe", "eval"])]
    test_traffic: Option<String>,
    #[arg(long, hide = true, value_parser = ["manual", "auto", "default"])]
    model_selected_by: Option<String>,
    #[arg(long, hide = true, conflicts_with = "timeout")]
    timeout_s: Option<u64>,
    #[arg(long, hide = true, conflicts_with = "fast", action = clap::ArgAction::Set)]
    fast_mode: Option<bool>,
}

// Accept a tracker-specific spelling such as --demo-card DEMO-17 only
// when the flag and ticket agree. Clap owns parsing, including duplicates,
// "--" and diagnostics. The alias must live for the lifetime of the command.
fn card_alias() -> Option<&'static str> {
    static ALIAS: OnceLock<Option<String>> = OnceLock::new();
    ALIAS
        .get_or_init(|| {
            let mut argv = std::env::args_os()
                .skip(1)
                .take_while(|arg| arg != "--")
                .peekable();
            while let Some(arg) = argv.next() {
                let Some(raw) = arg.to_str() else { continue };
                let (flag, inline) = raw
                    .split_once('=')
                    .map_or((raw, None), |(k, v)| (k, Some(v)));
                let Some(name) = flag.strip_prefix("--") else {
                    continue;
                };
                let Some(prefix) = name.strip_suffix("-card") else {
                    continue;
                };
                let Some(value) = inline.or(argv.peek().and_then(|arg| arg.to_str())) else {
                    continue;
                };
                if !prefix.is_empty()
                    && prefix.bytes().all(|b| b.is_ascii_lowercase())
                    && value
                        .split_once('-')
                        .is_some_and(|(key, _)| key.eq_ignore_ascii_case(prefix))
                {
                    return Some(name.to_owned());
                }
            }
            None
        })
        .as_deref()
}

pub(crate) fn emit_error(message: &str) {
    println!(
        "{}",
        json!({"status":"error","error":message,"retryable":false})
    );
}

impl EngineeringArgs {
    pub(crate) fn active(&self) -> bool {
        self != &Self::default()
    }
}

pub(crate) fn prepare(args: &mut DispatchArgs) -> Result<()> {
    let job = &args.engineering;
    if !job.active() {
        return Ok(());
    }
    ensure!(
        !args.detach && !args.stream && args.events.is_none(),
        "engineering dispatch requires synchronous, non-streaming output"
    );
    ensure!(
        args.session.is_none() && args.resume.is_none(),
        "engineering dispatch cannot verify session ownership"
    );
    ensure!(
        args.sandbox.is_none_or(|s| s == SandboxArg::ReadOnly),
        "engineering dispatch only supports --sandbox read-only"
    );
    args.sandbox = Some(SandboxArg::ReadOnly);
    ensure!(
        args.provider.is_some() || args.profile.is_some(),
        "engineering dispatch requires an explicit provider or profile"
    );
    ensure!(
        !args
            .provider
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("auto")),
        "engineering dispatch cannot use automatic routing"
    );
    ensure!(job.round_kind.is_some(), "--round-kind is required");
    ensure!(job.role.is_some(), "--role is required");
    ensure!(
        job.card
            .as_deref()
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(key, number)| {
                !key.is_empty()
                    && key.bytes().all(|c| c.is_ascii_uppercase())
                    && !number.is_empty()
                    && number.bytes().all(|c| c.is_ascii_digit())
            }),
        "--card is required and must match PROJECT-digits"
    );

    let seconds = job.timeout_s.or(args.timeout).unwrap_or(DEFAULT_TIMEOUT_S);
    ensure!(
        seconds > 0
            && Instant::now()
                .checked_add(Duration::from_secs(seconds))
                .is_some(),
        "timeout must be a representable positive number of seconds"
    );
    args.timeout = Some(seconds);
    args.fast = job.fast_mode.or(args.fast);
    ensure!(
        !args.label.iter().any(|s| s.starts_with("engineering.")),
        "engineering labels are reserved"
    );
    for (key, value) in [
        ("card", job.card.as_deref()),
        ("role", job.role.as_deref()),
        ("round_kind", job.round_kind.as_deref()),
        ("test_scope_requested", job.test_scope.as_deref()),
        (
            "test_traffic",
            Some(job.test_traffic.as_deref().unwrap_or("none")),
        ),
        ("model_selected_by", job.model_selected_by.as_deref()),
    ] {
        if let Some(value) = value {
            args.label.push(format!("engineering.{key}={value}"));
        }
    }
    args.label.push(format!("engineering.timeout_s={seconds}"));
    Ok(())
}

// HTTP encoders flatten extra fields or use them in preference to typed
// parameters. Only accept passthroughs that preserve the resolved plan.
fn validate_http_params(bound: &BoundTarget) -> Result<()> {
    let protocol = bound.target.protocol;
    let effort = bound.params.effort;
    // Native OpenAI clients encode max as xhigh, but the record would say max.
    ensure!(
        !matches!(protocol, Protocol::OpenaiChat | Protocol::OpenaiResponses)
            || effort != Some(Effort::Max),
        "engineering dispatch cannot send max effort unchanged over this protocol"
    );
    for (key, value) in &bound.params.extra {
        match (protocol, key.as_str()) {
            (_, "stream") => ensure!(
                value.as_bool() == Some(false),
                "synchronous engineering dispatch requires params.extra.stream to be false"
            ),
            (Protocol::OpenaiChat, "reasoning_effort") => ensure!(
                effort.is_some_and(|level| value == level.as_str()),
                "params.extra.reasoning_effort must match the resolved effort"
            ),
            (Protocol::OpenaiResponses, "reasoning") => ensure!(
                effort.is_some_and(|level| value == &json!({"effort": level.as_str()})),
                "params.extra.reasoning must contain only the resolved effort"
            ),
            _ => bail!(
                "unsupported params.extra for engineering dispatch over {protocol}. Use structured profile parameters"
            ),
        }
    }
    Ok(())
}

// How the one-shot adapter actually selects a destination. Provider mappings
// cannot grant a transport the adapter doesn't implement.
enum EndpointDelivery {
    NativeOnly,
    ClaudeEnvironment,
    CodexInlineProvider,
}

impl EndpointDelivery {
    fn verify(self, bound: &BoundTarget, config: &ResolvedConfig) -> Result<()> {
        let id = bound.target.provider.as_str();
        let Some(endpoint) = &bound.endpoint else {
            bail!("engineering dispatch requires a resolved CLI endpoint")
        };
        let custom = endpoint.has_base_url_override();
        let auth = endpoint.auth.as_ref().map(|material| material.style);
        let Ok(provider) = config.providers.get(id) else {
            // The implicit local provider resolves to an empty endpoint.
            ensure!(
                id == "local" && !custom && auth.is_none(),
                "engineering dispatch cannot verify the CLI endpoint"
            );
            return Ok(());
        };
        ensure!(
            provider.base_url == endpoint.base_url
                && provider.api_key_env.as_ref().map(|_| provider.auth_style) == auth
                && provider.extra.is_empty(),
            "engineering dispatch cannot verify the complete provider endpoint configuration"
        );
        if custom {
            let base = &endpoint.base_url;
            ensure!(
                !base
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
                    && base.split_once("://").is_some_and(|(scheme, rest)| {
                        (scheme.eq_ignore_ascii_case("http")
                            || scheme.eq_ignore_ascii_case("https"))
                            && !rest.starts_with('/')
                    })
                    && vyane_protocol::endpoint_routing_digest(base).is_ok(),
                "engineering dispatch requires an unambiguous HTTP endpoint"
            );
        }

        // Derive the complete environment projection of this adapter. Existing
        // provider rules may only repeat a channel already selected by the job.
        // Never add injections or inspect the credential itself.
        let mut channels = Vec::new();
        match self {
            Self::NativeOnly => ensure!(
                !custom && auth.is_none(),
                "engineering dispatch cannot pass a custom endpoint to this CLI adapter"
            ),
            Self::ClaudeEnvironment => {
                channels.push(("ANTHROPIC_MODEL", "model"));
                if custom {
                    channels.push(("ANTHROPIC_BASE_URL", "base_url"));
                }
                if let Some(style) = auth {
                    let key = match style {
                        AuthStyle::Bearer => "ANTHROPIC_AUTH_TOKEN",
                        AuthStyle::XApiKey => "ANTHROPIC_API_KEY",
                    };
                    channels.push((key, "api_key"));
                }
            }
            Self::CodexInlineProvider => {
                // Codex receives the URL and wire API via -c, never via env.
                if let Some(style) = auth {
                    ensure!(
                        style == AuthStyle::Bearer,
                        "engineering dispatch cannot pass this endpoint authentication to Codex"
                    );
                    channels.push(("OPENAI_API_KEY", "api_key"));
                }
            }
        }
        ensure!(
            provider
                .env_inject
                .iter()
                .all(|(key, source)| channels.contains(&(key.as_str(), source.as_str()))),
            "engineering dispatch cannot verify this CLI endpoint environment"
        );
        Ok(())
    }
}

// The kernel builds both HarnessJob and RunRecord from this single target.
// Construct it from the adapter's typed inputs, never an open-ended flag map.
// In particular, profile defaults must not reach the kernel's effort-dropping
// fallback, and aliases must never be read again at argv construction time.
fn harness_target(
    bound: BoundTarget,
    task: &TaskSpec,
    config: &ResolvedConfig,
    explicit: bool,
) -> Result<BoundTarget> {
    let Some(kind) = &bound.target.harness else {
        bail!("engineering dispatch requires a named CLI adapter")
    };
    let capabilities = kind.capabilities();
    ensure!(
        (kind.is_builtin_pool() || (explicit && kind.is_explicit_only()))
            && task.sandbox == Sandbox::ReadOnly
            && capabilities.supports_sandbox(task.sandbox),
        "engineering dispatch requires an admitted read-only adapter"
    );
    ensure!(
        task.session.is_none() && task.native_resume.is_none(),
        "engineering dispatch cannot resume a session"
    );
    let model = bound.target.model.as_str();
    ensure!(
        !model.starts_with('-') && !model.chars().any(|c| c.is_whitespace() || c.is_control()),
        "engineering dispatch requires a single CLI model identifier"
    );
    let workdir = task.workdir.as_deref();
    ensure!(
        workdir.is_none_or(|dir| !dir.as_os_str().as_encoded_bytes().starts_with(b"-")),
        "engineering dispatch workdir cannot be a CLI option"
    );
    let delivery = match kind.as_str() {
        "agy" => {
            vyane_service::validate_agy_model_syntax(model)?;
            ensure!(
                workdir.is_some_and(|dir| !dir.as_os_str().is_empty()),
                "engineering dispatch requires an explicit workdir for agy"
            );
            EndpointDelivery::NativeOnly
        }
        // These adapters put the task on argv without an option terminator.
        "opencode" | "codebuddy" | "kimi-code" => {
            ensure!(
                !task.prompt.trim_start().starts_with('-'),
                "engineering dispatch cannot pass an option-shaped task to {kind}"
            );
            EndpointDelivery::NativeOnly
        }
        "cursor-cli" => EndpointDelivery::NativeOnly,
        "claude-code" if bound.target.protocol == Protocol::AnthropicMessages => {
            EndpointDelivery::ClaudeEnvironment
        }
        "codex-cli"
            if matches!(
                bound.target.protocol,
                Protocol::OpenaiChat | Protocol::OpenaiResponses
            ) =>
        {
            EndpointDelivery::CodexInlineProvider
        }
        _ => bail!("unsupported adapter or endpoint protocol for engineering dispatch"),
    };
    delivery.verify(&bound, config)?;
    let effort = bound.params.effort;
    ensure!(
        effort.is_none_or(|level| capabilities.supports_effort(level)),
        "engineering dispatch cannot apply the selected effort to {kind}"
    );
    let params = GenParams {
        effort,
        ..Default::default()
    };
    ensure!(
        bound.params == params,
        "engineering dispatch only supports structured effort for {kind}. Remove params.extra and other generation parameters"
    );
    Ok(BoundTarget { params, ..bound })
}

pub(crate) fn freeze_plan(
    args: &DispatchArgs,
    mut plan: DispatchPlan,
    task: &TaskSpec,
    config: &ResolvedConfig,
) -> Result<DispatchPlan> {
    if !args.engineering.active() {
        return Ok(plan);
    }
    let Ok([bound]) = <[BoundTarget; 1]>::try_from(plan.chain) else {
        bail!("engineering dispatch requires one target without failover")
    };
    // Flattened parameters can add a second model key after profile resolution.
    // The receipt and cost estimate must describe the only model sent.
    ensure!(
        !bound.params.extra.contains_key("model"),
        "engineering dispatch rejects params.extra.model; set the profile model or use --model"
    );
    let model = bound.target.model.as_str();
    ensure!(
        !model.trim().is_empty()
            && !model.eq_ignore_ascii_case("auto")
            && args
                .model
                .as_deref()
                .is_none_or(|requested| requested == model),
        "engineering dispatch requires an unambiguous model"
    );
    ensure!(
        args.provider
            .as_deref()
            .is_none_or(|p| p == bound.target.provider.as_str()),
        "engineering dispatch provider mismatch"
    );
    ensure!(
        args.effort
            .is_none_or(|level| Some(level) == bound.params.effort),
        "engineering dispatch effort mismatch"
    );
    let explicit = args.allow_explicit_harness || plan.profile_admits_explicit_harness;
    plan.chain = vec![match bound.transport {
        AdapterTransport::DirectHttp => {
            validate_http_params(&bound)?;
            bound
        }
        AdapterTransport::CliWrap => harness_target(bound, task, config, explicit)?,
        _ => bail!("unsupported transport for engineering dispatch"),
    }];
    Ok(plan)
}

pub(crate) fn emit_outcome(outcome: &DispatchOutcome, timeout_s: u64) {
    let record = &outcome.record;
    let complete = outcome.persistence.is_complete();
    // The kernel has one run ID. Both lookups must resolve to that same
    // terminal record. A native session handle is never a ledger lookup key.
    let mut receipt = json!({
        "record": record, "output": outcome.output, "persistence": outcome.persistence,
        "status": record.status, "error": record.error, "run_id": record.run_id,
        "dispatch_run_id": record.run_id, "session_id": outcome.native_session_id,
        "provider": record.target.provider, "model": record.target.model,
        "harness": record.target.harness, "observed_model": record.effective_model,
        "sandbox": record.sandbox, "token_usage": record.usage, "total_cost_usd": record.cost_usd,
        "timeout_s": timeout_s, "persistence_complete": complete, "retryable": false,
    });
    if record.target.harness.is_some() {
        // Values sent to the child. Only the child's own report can populate
        // observed_model. There is no equivalent observed effort in the API.
        receipt["requested_model"] = json!(record.target.model);
        receipt["requested_effort"] = json!(record.labels.get(APPLIED_EFFORT_LABEL));
    }
    if let Some(id) = &outcome.native_session_id {
        receipt["native_session_id"] = json!(id);
    }
    for field in [
        "card",
        "role",
        "round_kind",
        "test_scope_requested",
        "test_traffic",
        "model_selected_by",
    ] {
        if let Some(value) = record.labels.get(&format!("engineering.{field}")) {
            receipt[field] = json!(value);
        }
    }
    if record.status == RunStatus::Success && !complete {
        receipt["code"] = json!("success_unpersisted");
    }
    println!("{receipt}");
}
