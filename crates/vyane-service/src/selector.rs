//! Selector resolution: turning a raw selector string into a failover chain.
//!
//! A selector is either a *profile name* (resolved through the config's
//! failover chain, so a profile with a `failover` list yields multiple targets)
//! or a *provider/model pair* (`provider/model`, always a single target: direct
//! HTTP for a provider with an HTTP endpoint, or the one CLI harness the
//! profiles bind to a provider with an empty `base_url`; see
//! [`resolve_target_chain`]). This is the single chokepoint the dispatch path, the detached
//! worker, and the workflow engine all share — the env lookup is injected so
//! secrets-file resolution stays identical across every front-end.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use vyane_config::{
    ConfigLayers, ProfilePatch, RawRoot, ResolvedConfig, default_cli_protocol_for_harness,
};
use vyane_core::{
    AdapterTransport, BoundTarget, Endpoint, ErrorKind, GenParams, HarnessKind, ModelId,
    ProviderId, Sandbox, Target, VyaneError,
};

use crate::config::LoadedConfig;
use crate::factory::{
    AssemblerFactory, assembler_support_error, validate_explicit_assembler_combo,
};

/// Per-request `--harness` and `-m/--model` overrides supplied alongside a selector.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestTargetOverrides {
    pub harness: Option<String>,
    pub model: Option<String>,
}

/// Authority boundary of the caller requesting target + override resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchCallerOrigin {
    /// Remote or programmatic boundary (MCP, REST, ACP, background agent):
    /// forbids bare `harness` zero-config synthesis, forbids rewriting a
    /// profile or `provider/model` onto a different CLI harness, and restricts
    /// `model` overrides on `allow_explicit_harness = true` profiles to
    /// `allowed_models` or the profile's own configured `model`/`models`.
    RemoteBoundary,
    /// Local CLI operator (`vyane dispatch`) or detached worker replaying an
    /// admitted CLI request.
    LocalCli { allow_explicit_harness_flag: bool },
}

/// Resolved target chain plus profile sandbox defaults, sandbox ceiling, and
/// explicit-harness admission provenance.
#[derive(Debug, Clone)]
pub struct ResolvedDispatchChain {
    pub selector: String,
    pub chain: Vec<BoundTarget>,
    pub profile_default_sandbox: Option<Sandbox>,
    pub profile_max_sandbox: Option<Sandbox>,
    pub profile_admits_explicit_harness: bool,
}

#[derive(Debug, Clone)]
enum ParsedHarnessOverride {
    DirectHttp,
    Cli(HarnessKind),
}

fn parse_harness_override(raw: Option<&str>) -> vyane_core::Result<Option<ParsedHarnessOverride>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(VyaneError::config("harness override must be non-empty"));
    }
    if trimmed.chars().any(|ch| ch.is_ascii_uppercase()) {
        return Err(VyaneError::config(format!(
            "harness `{trimmed}` must be lowercase (use `claude-code`, `codex-cli`, `opencode`, or `none`)"
        )));
    }
    if trimmed == "none" {
        return Ok(Some(ParsedHarnessOverride::DirectHttp));
    }
    let kind = HarnessKind::from(trimmed);
    if !kind.is_supported_cli() {
        return Err(VyaneError::unsupported(
            "CLI harness is not supported by this assembler",
        ));
    }
    Ok(Some(ParsedHarnessOverride::Cli(kind)))
}

fn parse_model_override(raw: Option<&str>) -> vyane_core::Result<Option<ModelId>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(VyaneError::config(
            "model override must be non-empty and free of control characters",
        ));
    }
    Ok(Some(ModelId::new(trimmed)))
}

fn validate_overridden_target(
    loaded: &LoadedConfig,
    bound: &BoundTarget,
) -> vyane_core::Result<()> {
    validate_explicit_assembler_combo(
        bound.transport,
        bound.target.protocol,
        bound.target.harness.as_ref(),
    )
    .map_err(assembler_support_error)?;
    let factory = AssemblerFactory::new(loaded.config.clone());
    factory.check_target_capability(bound)?;
    factory.validate_harness_endpoint_exclusivity(bound)?;
    Ok(())
}

/// Unified target + override resolution under [`DispatchCallerOrigin::RemoteBoundary`].
pub fn resolve_dispatch_chain(
    loaded: &LoadedConfig,
    raw: &str,
    overrides: &RequestTargetOverrides,
) -> Result<ResolvedDispatchChain> {
    resolve_dispatch_chain_with_origin(loaded, raw, overrides, DispatchCallerOrigin::RemoteBoundary)
}

/// Unified target + override resolution shared across CLI, MCP, REST, and detached workers.
pub fn resolve_dispatch_chain_with_origin(
    loaded: &LoadedConfig,
    raw: &str,
    overrides: &RequestTargetOverrides,
    origin: DispatchCallerOrigin,
) -> Result<ResolvedDispatchChain> {
    let parsed_harness = parse_harness_override(overrides.harness.as_deref())?;
    let parsed_model = parse_model_override(overrides.model.as_deref())?;
    let has_overrides = parsed_harness.is_some() || parsed_model.is_some();

    // Case 1: Standalone `--harness <H> [-m <M>]` without a profile or target selector.
    if raw.trim().is_empty() {
        let kind = match parsed_harness {
            None => {
                return Err(
                    VyaneError::config("dispatch requires a target, profile, or harness").into(),
                );
            }
            Some(ParsedHarnessOverride::DirectHttp) => {
                return Err(VyaneError::config(
                    "`--harness none` requires `--profile` or `--provider` with an HTTP endpoint",
                )
                .into());
            }
            Some(ParsedHarnessOverride::Cli(kind)) => kind,
        };
        match origin {
            DispatchCallerOrigin::RemoteBoundary => {
                return Err(VyaneError::unsupported(
                    "standalone harness selection without a named profile is not permitted",
                )
                .into());
            }
            DispatchCallerOrigin::LocalCli {
                allow_explicit_harness_flag: false,
            } => {
                return Err(VyaneError::unsupported(
                    "standalone `--harness` without a named profile requires `--allow-explicit-harness`",
                )
                .into());
            }
            DispatchCallerOrigin::LocalCli {
                allow_explicit_harness_flag: true,
            } => {}
        }
        let protocol = default_cli_protocol_for_harness(&kind);
        let model = parsed_model.unwrap_or_else(|| ModelId::new(""));
        let selector = if model.as_str().is_empty() {
            format!("local/{}", kind.as_str())
        } else {
            format!("local/{}", model.as_str())
        };
        let bound = BoundTarget {
            target: Target {
                provider: ProviderId::new("local"),
                protocol,
                harness: Some(kind),
                model,
            },
            transport: AdapterTransport::CliWrap,
            endpoint: Some(Endpoint {
                base_url: String::new(),
                auth: None,
            }),
            params: GenParams::default(),
        };
        validate_overridden_target(loaded, &bound)?;
        return Ok(ResolvedDispatchChain {
            selector,
            chain: vec![bound],
            profile_default_sandbox: None,
            profile_max_sandbox: None,
            profile_admits_explicit_harness: false,
        });
    }

    // Case 2: Explicit `profile:<name>` selector.
    if let Some(profile_name) = raw.strip_prefix("profile:") {
        if profile_name.is_empty() {
            bail!("profile selector must include a name after `profile:`");
        }
        return resolve_named_profile_chain(
            loaded,
            raw,
            profile_name,
            parsed_harness,
            parsed_model,
            origin,
        );
    }

    // Case 3: Explicit `target:<provider>/<model>` or `<provider>/<model>` selector.
    if raw.starts_with("target:") || parse_provider_model(raw).is_some() {
        if parsed_harness.is_some() {
            match (origin, parsed_harness.as_ref()) {
                (DispatchCallerOrigin::RemoteBoundary, _) => {
                    return Err(VyaneError::unsupported(
                        "overriding harness on a provider/model selector is not permitted; use a named profile",
                    )
                    .into());
                }
                (
                    DispatchCallerOrigin::LocalCli {
                        allow_explicit_harness_flag: false,
                    },
                    Some(ParsedHarnessOverride::Cli(_)),
                ) => {
                    return Err(VyaneError::unsupported(
                        "overriding `--harness` onto a CLI harness requires `--allow-explicit-harness`",
                    )
                    .into());
                }
                _ => {}
            }
        }
        if parsed_model.is_some() {
            let has_inline_model = raw
                .strip_prefix("target:")
                .map(|s| parse_provider_model(s).is_some())
                .unwrap_or_else(|| parse_provider_model(raw).is_some());
            if has_inline_model {
                return Err(VyaneError::config(
                    "explicit model override cannot be combined with a provider/model target selector",
                )
                .into());
            }
        }
        let mut chain = resolve_target_chain(loaded, raw)?;
        if has_overrides {
            let Some(bound) = chain.first_mut() else {
                bail!("resolved target chain is empty");
            };
            if let Some(model) = parsed_model {
                bound.target.model = model;
            }
            if let Some(harness_override) = parsed_harness {
                match harness_override {
                    ParsedHarnessOverride::DirectHttp => {
                        bound.target.harness = None;
                        bound.transport = AdapterTransport::DirectHttp;
                        if bound
                            .endpoint
                            .as_ref()
                            .is_none_or(|ep| ep.base_url.trim().is_empty())
                        {
                            return Err(VyaneError::config(format!(
                                "provider `{}` has no HTTP endpoint (empty base_url) and cannot run with `harness = \"none\"`",
                                bound.target.provider
                            ))
                            .into());
                        }
                    }
                    ParsedHarnessOverride::Cli(kind) => {
                        if bound.target.provider.as_str() == "local" {
                            bound.target.protocol = default_cli_protocol_for_harness(&kind);
                        }
                        bound.target.harness = Some(kind);
                        bound.transport = AdapterTransport::CliWrap;
                    }
                }
            }
            validate_overridden_target(loaded, bound)?;
        }
        return Ok(ResolvedDispatchChain {
            selector: raw.to_string(),
            chain,
            profile_default_sandbox: None,
            profile_max_sandbox: None,
            profile_admits_explicit_harness: false,
        });
    }

    // Case 4: Bare profile name.
    resolve_named_profile_chain(loaded, raw, raw, parsed_harness, parsed_model, origin)
}

fn resolve_named_profile_chain(
    loaded: &LoadedConfig,
    raw_selector: &str,
    profile_name: &str,
    parsed_harness: Option<ParsedHarnessOverride>,
    parsed_model: Option<ModelId>,
    origin: DispatchCallerOrigin,
) -> Result<ResolvedDispatchChain> {
    if parsed_harness.is_none() && parsed_model.is_none() {
        let (primary, chain) = loaded
            .config
            .resolve_failover_targets_with(profile_name, &|key| loaded.env_lookup(key))?;
        return Ok(ResolvedDispatchChain {
            selector: raw_selector.to_string(),
            chain,
            profile_default_sandbox: primary.sandbox,
            profile_max_sandbox: primary.max_sandbox,
            profile_admits_explicit_harness: primary.allow_explicit_harness,
        });
    }

    let orig_patch = loaded.config.profiles.get(profile_name).ok_or_else(|| {
        VyaneError::new(
            ErrorKind::NotFound,
            format!("unknown profile `{profile_name}`"),
        )
    })?;

    let original_harness = match orig_patch.harness.as_deref() {
        None | Some("none") => None,
        Some(raw) => Some(HarnessKind::from(raw)),
    };

    let mut patched = orig_patch.clone();
    // Overriding `--harness` or `-m` pins a single target derived from this profile.
    patched.failover = None;

    if let Some(ref new_model) = parsed_model {
        orig_patch.validate_model_allowed(profile_name, new_model)?;
        if origin == DispatchCallerOrigin::RemoteBoundary
            && orig_patch.allows_explicit_harness()
            && orig_patch.allowed_models.is_none()
        {
            let matches_declared = orig_patch
                .model
                .as_ref()
                .is_some_and(|pinned| pinned.as_str() == new_model.as_str())
                || orig_patch.models.as_ref().is_some_and(|roster| {
                    roster
                        .iter()
                        .any(|pinned| pinned.as_str() == new_model.as_str())
                });
            if !matches_declared {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    format!(
                        "remote model override `{}` on explicit-harness profile `{profile_name}` \
                         requires `allowed_models` or must match the profile's configured `model`/`models`",
                        new_model.as_str()
                    ),
                )
                .into());
            }
        }
        patched.model = Some(new_model.clone());
    }

    let had_harness_override = parsed_harness.is_some();
    if let Some(harness_override) = parsed_harness {
        match harness_override {
            ParsedHarnessOverride::DirectHttp => {
                if orig_patch.protocol_is_cli
                    || orig_patch.provider.as_deref().unwrap_or("local") == "local"
                {
                    return Err(VyaneError::new(
                        ErrorKind::Config,
                        format!(
                            "profile `{profile_name}` uses a CLI-only runtime and cannot run with `harness = \"none\"`"
                        ),
                    )
                    .into());
                }
                patched.harness = Some("none".to_owned());
            }
            ParsedHarnessOverride::Cli(kind) => {
                if original_harness.as_ref() != Some(&kind) {
                    match origin {
                        DispatchCallerOrigin::RemoteBoundary => {
                            return Err(VyaneError::unsupported(format!(
                                "overriding profile `{profile_name}` onto CLI harness `{kind}` is not permitted"
                            ))
                            .into());
                        }
                        DispatchCallerOrigin::LocalCli {
                            allow_explicit_harness_flag: false,
                        } => {
                            let detail = if kind.is_explicit_only() {
                                format!(
                                    "{}; overriding profile `{profile_name}` onto `{kind}` requires `--allow-explicit-harness`",
                                    crate::factory::EXPLICIT_ONLY_HARNESS_MESSAGE
                                )
                            } else {
                                format!(
                                    "overriding profile `{profile_name}` onto CLI harness `{kind}` requires `--allow-explicit-harness`"
                                )
                            };
                            return Err(VyaneError::unsupported(detail).into());
                        }
                        DispatchCallerOrigin::LocalCli {
                            allow_explicit_harness_flag: true,
                        } => {}
                    }
                }
                patched.harness = Some(kind.as_str().to_owned());
                if patched.provider.as_deref().unwrap_or("local") == "local" {
                    patched.protocol = None;
                    patched.protocol_is_cli = true;
                }
            }
        }
    }

    let mut temp_config = loaded.config.clone();
    temp_config
        .profiles
        .insert(profile_name.to_owned(), patched);
    let primary =
        temp_config.resolve_profile_target_with(profile_name, &|key| loaded.env_lookup(key))?;
    validate_overridden_target(loaded, &primary.bound)?;

    // CP-PF-3: `allow_explicit_harness = true` is strictly bound to the profile's
    // originally declared `harness`. Switching `--harness` to a different
    // `EXPLICIT_ONLY_HARNESSES` member immediately revokes the profile grant.
    let effective_harness = primary.bound.target.harness.as_ref();
    let switched_to_different_explicit_harness = had_harness_override
        && effective_harness
            .is_some_and(|h2| h2.is_explicit_only() && original_harness.as_ref() != Some(h2));
    let profile_admits_explicit_harness =
        orig_patch.allows_explicit_harness() && !switched_to_different_explicit_harness;

    Ok(ResolvedDispatchChain {
        selector: raw_selector.to_string(),
        chain: vec![primary.bound],
        profile_default_sandbox: primary.sandbox,
        profile_max_sandbox: primary.max_sandbox,
        profile_admits_explicit_harness,
    })
}

/// Resolve a raw selector into a `Vec<BoundTarget>` failover chain.
///
/// - `profile:<name>` → force profile-name resolution. This is the escape hatch
///   for a profile literally named `auto`, which otherwise selects routing.
/// - `target:<provider>/<model>` → force provider/model resolution, including a
///   provider id that itself begins with the reserved `profile:` prefix.
/// - `target:<provider>/` (empty model) → only for a CLI-harness provider (see
///   below): the harness runs with its own default model.
/// - `provider/model` → a synthetic single target with no failover. A
///   provider with an HTTP endpoint resolves to direct HTTP, as before. A
///   provider with no endpoint (empty `base_url`) is only usable through a CLI
///   harness, so the target uses the one harness the configured profiles bind
///   to that provider; when no single harness is bound, resolution fails and
///   names `--profile` instead of falling back to direct HTTP.
/// - anything else → treated as a profile name and resolved through
///   [`ResolvedConfig::resolve_failover_with`], expanding the profile's
///   declared failover legs.
pub fn resolve_target_chain(loaded: &LoadedConfig, raw: &str) -> Result<Vec<BoundTarget>> {
    if let Some(profile) = raw.strip_prefix("profile:") {
        if profile.is_empty() {
            bail!("profile selector must include a name after `profile:`");
        }
        return Ok(loaded
            .config
            .resolve_failover_with(profile, &|key| loaded.env_lookup(key))?);
    }
    if let Some(explicit) = raw.strip_prefix("target:") {
        if let Some(provider) = explicit
            .strip_suffix('/')
            .filter(|provider| !provider.is_empty() && !provider.contains('/'))
            && harness_backed_provider(&loaded.config, provider)
        {
            let root = provider_model_config(&loaded.config, provider, "")?;
            return resolve_temp_profile(root, "__cli_target", loaded);
        }
        let (provider, model) = parse_provider_model(explicit).ok_or_else(|| {
            anyhow::anyhow!(
                "target selector must be `target:<provider>/<model>` with non-empty parts"
            )
        })?;
        let root = provider_model_config(&loaded.config, provider, model)?;
        return resolve_temp_profile(root, "__cli_target", loaded);
    }
    if let Some((provider, model)) = parse_provider_model(raw) {
        let root = provider_model_config(&loaded.config, provider, model)?;
        return resolve_temp_profile(root, "__cli_target", loaded);
    }
    Ok(loaded
        .config
        .resolve_failover_with(raw, &|key| loaded.env_lookup(key))?)
}

/// Parse a `provider/model` selector, returning `None` when the string is not
/// in that form (so the caller falls back to profile-name resolution).
pub fn parse_provider_model(raw: &str) -> Option<(&str, &str)> {
    let (provider, model) = raw.split_once('/')?;
    (!provider.is_empty() && !model.is_empty()).then_some((provider, model))
}

/// Split a comma-separated target list, trimming whitespace and dropping empties.
/// Errors when the list is empty after cleaning.
pub fn split_targets(raw: &str) -> Result<Vec<String>> {
    let targets = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    if targets.is_empty() {
        bail!("targets must include at least one target");
    }
    Ok(targets)
}

/// Whether `provider` is configured without an HTTP endpoint (empty
/// `base_url`), so it can only run through a CLI harness. Unknown providers
/// are not harness-backed; their lookup error is reported by the caller.
#[must_use]
pub fn harness_backed_provider(config: &ResolvedConfig, provider: &str) -> bool {
    config
        .providers
        .get(provider)
        .is_ok_and(|provider| provider.base_url.trim().is_empty())
}

/// The CLI harness a `provider/model` selector runs through, or `None` for
/// direct HTTP.
///
/// The harness binding lives on profiles, not on providers, so a provider
/// with an HTTP endpoint keeps the documented direct-HTTP meaning of
/// `provider/model`. A provider with no endpoint cannot be reached over
/// direct HTTP: it uses the single harness its profiles bind, and fails when
/// there is none or more than one rather than silently changing the
/// execution layer.
pub(crate) fn provider_harness(config: &ResolvedConfig, provider: &str) -> Result<Option<String>> {
    if !harness_backed_provider(config, provider) {
        return Ok(None);
    }
    let harnesses = config
        .profiles
        .values()
        .filter(|profile| profile.provider.as_deref() == Some(provider))
        .filter_map(|profile| profile.harness.as_deref().map(str::trim))
        .filter(|harness| !harness.is_empty() && *harness != "none")
        .collect::<std::collections::BTreeSet<_>>();
    let mut iter = harnesses.iter();
    match (iter.next(), iter.next()) {
        (Some(harness), None) => Ok(Some((*harness).to_string())),
        (None, _) => bail!(
            "provider `{provider}` has no HTTP endpoint (empty base_url) and no profile binds it \
             to a CLI harness, so a provider/model target cannot run; select a profile that \
             sets `harness` with --profile <name>"
        ),
        (Some(_), Some(_)) => bail!(
            "provider `{provider}` has no HTTP endpoint (empty base_url) and its profiles bind \
             different CLI harnesses ({}), so a provider/model target is ambiguous; select one \
             profile with --profile <name>",
            harnesses.iter().copied().collect::<Vec<_>>().join(", ")
        ),
    }
}

fn provider_model_config(config: &ResolvedConfig, provider: &str, model: &str) -> Result<RawRoot> {
    let provider_config = config.providers.get(provider)?;
    let harness = provider_harness(config, provider)?;
    let profile = ProfilePatch {
        provider: Some(provider.to_string()),
        protocol: Some(provider_config.protocol),
        harness: Some(harness.unwrap_or_else(|| "none".to_string())),
        model: Some(ModelId::new(model)),
        ..Default::default()
    };
    let mut profiles = BTreeMap::new();
    profiles.insert("__cli_target".to_string(), profile);
    Ok(RawRoot {
        providers: BTreeMap::new(),
        profiles,
        cost: Default::default(),
        native_permissions: None,
        harness_permissions: None,
    })
}

fn resolve_temp_profile(
    root: RawRoot,
    profile: &str,
    loaded: &LoadedConfig,
) -> Result<Vec<BoundTarget>> {
    let mut layers = ConfigLayers::new();
    layers.providers = loaded.config.providers.clone();
    layers.profiles = loaded.config.profiles.clone();
    layers.native_permission_ceilings = loaded.config.native_permission_ceilings.clone();
    layers.harness_permission_ceilings = loaded.config.harness_permission_ceilings.clone();
    layers.model_rates = loaded.config.model_rates.clone();
    layers.merge(&root)?;
    let config: ResolvedConfig = layers.into();
    Ok(vec![config.resolve_profile_with(profile, &|key| {
        loaded.env_lookup(key)
    })?])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_model_split() {
        assert_eq!(
            parse_provider_model("openai/gpt-4o"),
            Some(("openai", "gpt-4o"))
        );
        assert_eq!(
            parse_provider_model("anthropic/claude-4"),
            Some(("anthropic", "claude-4"))
        );
    }

    #[test]
    fn profile_name_is_not_provider_model() {
        assert_eq!(parse_provider_model("default"), None);
        // No slash at all.
        assert_eq!(parse_provider_model("my-profile"), None);
    }

    #[test]
    fn profile_prefix_is_not_provider_model() {
        assert_eq!(parse_provider_model("profile:auto"), None);
    }

    #[test]
    fn target_prefix_can_escape_a_provider_starting_with_profile_prefix() {
        assert_eq!(
            parse_provider_model("profile:relay/model"),
            Some(("profile:relay", "model"))
        );
    }

    #[test]
    fn provider_model_rejects_empty_halves() {
        assert_eq!(parse_provider_model("/gpt-4o"), None);
        assert_eq!(parse_provider_model("openai/"), None);
        assert_eq!(parse_provider_model("/"), None);
    }

    #[test]
    fn cp_pf_3_and_4_trusted_profile_grant_invalidates_on_different_explicit_harness_and_blocks_relay_to_agy()
     {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
            [providers.custom-relay]
            base_url = "https://relay.example/v1"
            api_key_env = "RELAY_TEST_KEY"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "relay-m1"

            [providers.custom-relay.env_inject]
            OPENAI_API_KEY = "api_key"

            [profiles.trusted-agy]
            provider = "local"
            protocol = "cli"
            harness = "agy"
            model = "gemini-review"
            sandbox = "read-only"
            max_sandbox = "read-only"
            allow_explicit_harness = true
            allowed_models = ["gemini-review", "gemini-fast"]

            [profiles.relay-openai]
            provider = "custom-relay"
            protocol = "openai_chat"
            harness = "none"
            model = "relay-m1"
            "#,
        )
        .unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge_file(&cfg_path).unwrap();
        let mut secrets = BTreeMap::new();
        secrets.insert("RELAY_TEST_KEY".into(), "sk-relay-secret".into());
        let loaded = LoadedConfig {
            config: layers.into(),
            files: Vec::new(),
            secrets,
        };

        // 1. Trusted named profile admits its own declared explicit harness.
        let base = resolve_dispatch_chain(
            &loaded,
            "profile:trusted-agy",
            &RequestTargetOverrides::default(),
        )
        .unwrap();
        assert!(base.profile_admits_explicit_harness);
        assert_eq!(base.profile_default_sandbox, Some(Sandbox::ReadOnly));
        assert_eq!(base.profile_max_sandbox, Some(Sandbox::ReadOnly));

        // 2. Allowed `-m` model override preserves explicit admission.
        let model_ok = resolve_dispatch_chain(
            &loaded,
            "profile:trusted-agy",
            &RequestTargetOverrides {
                harness: None,
                model: Some("gemini-fast".into()),
            },
        )
        .unwrap();
        assert!(model_ok.profile_admits_explicit_harness);
        assert_eq!(model_ok.chain[0].target.model.as_str(), "gemini-fast");

        // 3. Disallowed `-m` model override fails closed against `allowed_models`.
        let model_blocked = resolve_dispatch_chain(
            &loaded,
            "profile:trusted-agy",
            &RequestTargetOverrides {
                harness: None,
                model: Some("unapproved-model".into()),
            },
        )
        .expect_err("unlisted model override must fail closed");
        assert_eq!(
            model_blocked
                .downcast_ref::<vyane_core::VyaneError>()
                .map(|e| e.kind),
            Some(vyane_core::ErrorKind::Config)
        );

        // 4. CP-PF-3: Remote boundary and CLI without `--allow-explicit-harness`
        // reject switching `--profile trusted-agy --harness cursor-cli` outright,
        // and even with CLI `--allow-explicit-harness` the profile's own
        // `profile_admits_explicit_harness` grant is revoked!
        let remote_switched = resolve_dispatch_chain(
            &loaded,
            "profile:trusted-agy",
            &RequestTargetOverrides {
                harness: Some("cursor-cli".into()),
                model: None,
            },
        )
        .expect_err("remote boundary must reject switching profile onto another CLI harness");
        assert_eq!(
            remote_switched
                .downcast_ref::<vyane_core::VyaneError>()
                .map(|e| e.kind),
            Some(vyane_core::ErrorKind::Unsupported)
        );

        let switched = resolve_dispatch_chain_with_origin(
            &loaded,
            "profile:trusted-agy",
            &RequestTargetOverrides {
                harness: Some("cursor-cli".into()),
                model: None,
            },
            DispatchCallerOrigin::LocalCli {
                allow_explicit_harness_flag: true,
            },
        )
        .unwrap();
        assert!(
            !switched.profile_admits_explicit_harness,
            "switching to a different explicit-only harness must revoke profile grant"
        );
        assert_eq!(
            switched.chain[0]
                .target
                .harness
                .as_ref()
                .map(|k| k.as_str()),
            Some("cursor-cli")
        );

        // 5. CP-PF-4: `--profile relay-openai --harness agy` fails closed before spawn,
        // even when local CLI passes `--allow-explicit-harness`!
        let relay_to_agy = resolve_dispatch_chain_with_origin(
            &loaded,
            "profile:relay-openai",
            &RequestTargetOverrides {
                harness: Some("agy".into()),
                model: None,
            },
            DispatchCallerOrigin::LocalCli {
                allow_explicit_harness_flag: true,
            },
        )
        .expect_err("relay profile forced onto agy must fail closed");
        assert_eq!(
            relay_to_agy
                .downcast_ref::<vyane_core::VyaneError>()
                .map(|e| e.kind),
            Some(vyane_core::ErrorKind::Unsupported)
        );
    }

    #[test]
    fn split_targets_basic() {
        assert_eq!(split_targets("a, b ,c").unwrap(), vec!["a", "b", "c"]);
    }

    #[test]
    fn split_targets_drops_empties_then_errors() {
        assert!(split_targets(" , , ").is_err());
        assert_eq!(split_targets("a,,b").unwrap(), vec!["a", "b"]);
    }

    /// The shape `vyane init --detect-harnesses` writes: endpoint-free
    /// providers whose profiles bind a CLI harness, next to an ordinary
    /// direct-HTTP provider that also has a harness profile.
    fn loaded(extend: impl FnOnce(&mut serde_json::Value)) -> LoadedConfig {
        let provider = |base_url: &str, auth_style: &str, protocol: &str, model: &str| {
            serde_json::json!({
                "base_url": base_url,
                "auth_style": auth_style,
                "protocol": protocol,
                "default_model": model,
            })
        };
        let profile = |provider: &str, protocol: &str, harness: &str, model: &str| {
            serde_json::json!({
                "provider": provider,
                "protocol": protocol,
                "harness": harness,
                "model": model,
            })
        };
        let mut value = serde_json::json!({
            "providers": {
                "claude-code": provider("", "x_api_key", "anthropic_messages", ""),
                "grok-build": provider("", "bearer", "openai_chat", ""),
                "http": provider(
                    "https://api.example.invalid/v1",
                    "bearer",
                    "anthropic_messages",
                    "http-default",
                ),
            },
            "profiles": {
                "claude-code": profile("claude-code", "anthropic_messages", "claude-code", ""),
                "grok-build": profile("grok-build", "openai_chat", "grok-build", ""),
                "http-cli": profile("http", "anthropic_messages", "claude-code", "m"),
            },
        });
        extend(&mut value);
        let root: RawRoot = serde_json::from_value(value).unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge(&root).unwrap();
        LoadedConfig {
            config: ResolvedConfig::from(layers),
            files: Vec::new(),
            secrets: BTreeMap::new(),
        }
    }

    fn single(loaded: &LoadedConfig, selector: &str) -> BoundTarget {
        let mut chain = resolve_target_chain(loaded, selector).unwrap();
        assert_eq!(chain.len(), 1, "{selector}");
        chain.remove(0)
    }

    #[test]
    fn provider_model_on_a_harness_provider_keeps_the_harness() {
        use vyane_core::{AdapterTransport, HarnessKind};
        let loaded = loaded(|_| {});
        for selector in ["claude-code/sonnet", "target:claude-code/sonnet"] {
            let bound = single(&loaded, selector);
            assert_eq!(
                bound.target.harness,
                Some(HarnessKind::ClaudeCode),
                "{selector}"
            );
            assert_eq!(bound.transport, AdapterTransport::CliWrap, "{selector}");
            assert_eq!(bound.target.model.as_str(), "sonnet", "{selector}");
        }
        // Empty model: the harness picks its own default.
        let bound = single(&loaded, "target:claude-code/");
        assert_eq!(bound.target.harness, Some(HarnessKind::ClaudeCode));
        assert_eq!(bound.target.model.as_str(), "");

        // An explicit-only harness resolves to that harness; admission
        // (`--allow-explicit-harness`) is enforced by the assembler, not here.
        let bound = single(&loaded, "grok-build/grok-model");
        assert_eq!(
            bound.target.harness,
            Some(HarnessKind::Other("grok-build".into()))
        );
        assert!(bound.target.harness.as_ref().unwrap().is_explicit_only());
    }

    #[test]
    fn provider_model_on_an_http_provider_stays_direct_http() {
        use vyane_core::AdapterTransport;
        let loaded = loaded(|_| {});
        let bound = single(&loaded, "http/other-model");
        assert_eq!(bound.target.harness, None);
        assert_eq!(bound.transport, AdapterTransport::DirectHttp);
        assert_eq!(bound.target.model.as_str(), "other-model");
        // The empty-model form is reserved for harness providers.
        let error = resolve_target_chain(&loaded, "target:http/").unwrap_err();
        assert!(error.to_string().contains("non-empty parts"), "{error:#}");
    }

    #[test]
    fn harness_provider_without_a_single_harness_names_profile_instead_of_http() {
        let unbound = loaded(|value| {
            value["providers"]["bare-cli"] = serde_json::json!({
                "base_url": "", "auth_style": "bearer", "protocol": "openai_chat",
            });
        });
        let error = resolve_target_chain(&unbound, "bare-cli/m").unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("no profile binds it"), "{text}");
        assert!(text.contains("--profile"), "{text}");

        let ambiguous = loaded(|value| {
            value["profiles"]["claude-via-codex"] = serde_json::json!({
                "provider": "claude-code", "protocol": "anthropic_messages",
                "harness": "codex-cli", "model": "",
            });
        });
        let error = resolve_target_chain(&ambiguous, "claude-code/m").unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("claude-code, codex-cli"), "{text}");
        assert!(text.contains("--profile"), "{text}");
    }

    #[test]
    fn whitespace_only_base_url_is_rejected_before_direct_http_dispatch() {
        use vyane_core::AdapterTransport;

        let loaded = loaded(|value| {
            value["providers"]["blank"] = serde_json::json!({
                "base_url": "   ",
                "auth_style": "bearer",
                "protocol": "openai_chat",
                "default_model": "m",
            });
            value["providers"]["padded"] = serde_json::json!({
                "base_url": " https://api.example.invalid/v1 ",
                "auth_style": "bearer",
                "protocol": "openai_chat",
                "default_model": "m",
            });
            value["profiles"]["blank-direct"] = serde_json::json!({
                "provider": "blank",
                "protocol": "openai_chat",
                "harness": "none",
                "model": "m",
            });
            value["profiles"]["blank-harness"] = serde_json::json!({
                "provider": "blank",
                "protocol": "openai_chat",
                "harness": "claude-code",
                "model": "m",
            });
            value["profiles"]["blank-leg"] = serde_json::json!({
                "provider": "http",
                "protocol": "anthropic_messages",
                "harness": "none",
                "model": "m",
                "failover": ["blank/m"],
            });
            value["profiles"]["padded"] = serde_json::json!({
                "provider": "padded",
                "protocol": "openai_chat",
                "harness": "none",
                "model": "m",
            });
        });

        let error = resolve_target_chain(&loaded, "blank-direct").unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("empty base_url"), "{text}");
        assert!(!text.contains("   "), "{text}");

        let harness = single(&loaded, "blank-harness");
        assert_eq!(harness.transport, AdapterTransport::CliWrap);
        assert_eq!(harness.endpoint.expect("endpoint").base_url, "   ");

        let via_provider = single(&loaded, "blank/m");
        assert_eq!(via_provider.transport, AdapterTransport::CliWrap);
        assert_eq!(via_provider.endpoint.expect("endpoint").base_url, "   ");

        let padded = single(&loaded, "padded");
        assert_eq!(padded.transport, AdapterTransport::DirectHttp);
        assert_eq!(
            padded.endpoint.expect("endpoint").base_url,
            " https://api.example.invalid/v1 "
        );

        let leg = resolve_target_chain(&loaded, "blank-leg").unwrap_err();
        let leg_text = format!("{leg:#}");
        assert!(leg_text.contains("empty base_url"), "{leg_text}");
    }

    #[test]
    fn s1_remote_boundary_rejects_harness_override_on_provider_model_selector() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
            [providers.custom-relay]
            base_url = "https://relay.example.invalid/v1"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "safe-model"
            "#,
        )
        .unwrap();
        let loaded = crate::config::load_config(Some(&cfg_path)).unwrap();
        for selector in ["custom-relay/safe-model", "target:custom-relay/safe-model"] {
            for harness_override in ["codex-cli", "claude-code", "none"] {
                let err = resolve_dispatch_chain(
                    &loaded,
                    selector,
                    &RequestTargetOverrides {
                        harness: Some(harness_override.into()),
                        model: None,
                    },
                )
                .expect_err("RemoteBoundary must reject harness override on provider/model");
                assert_eq!(
                    err.downcast_ref::<VyaneError>().map(|e| e.kind),
                    Some(ErrorKind::Unsupported),
                    "{selector} + {harness_override}: {err:#}"
                );
                let msg = format!("{err:#}");
                assert!(
                    msg.contains(
                        "overriding harness on a provider/model selector is not permitted"
                    ),
                    "{selector} + {harness_override}: {msg}"
                );
            }
        }
    }
}
