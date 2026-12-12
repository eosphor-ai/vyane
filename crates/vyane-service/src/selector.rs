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
use vyane_config::{ConfigLayers, ProfilePatch, RawRoot, ResolvedConfig};
use vyane_core::{BoundTarget, ModelId};

use crate::config::LoadedConfig;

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
fn provider_harness(config: &ResolvedConfig, provider: &str) -> Result<Option<String>> {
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
        sandbox: None,
        params: None,
        failover: None,
        tier: None,
        tags: None,
        stage: None,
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
    let mut layers = ConfigLayers {
        providers: loaded.config.providers.clone(),
        profiles: loaded.config.profiles.clone(),
        native_permission_ceilings: loaded.config.native_permission_ceilings.clone(),
        harness_permission_ceilings: loaded.config.harness_permission_ceilings.clone(),
        model_rates: loaded.config.model_rates.clone(),
    };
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
}
