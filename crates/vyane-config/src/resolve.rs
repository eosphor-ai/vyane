//! Profile and failover-chain resolution: turn the merged config state
//! (`vyane_provider::ProviderRegistry` + parsed profile patches) into
//! [`vyane_core::BoundTarget`]s, plus the `EnvPolicy` inject set for harness
//! targets.

use std::collections::BTreeMap;

use vyane_core::{
    AdapterTransport, BoundTarget, Endpoint, EnvPolicy, ErrorKind, GenParams, HarnessKind, ModelId,
    Result, Sandbox, Target, VyaneError,
};
use vyane_provider::ProviderRegistry;

use crate::layer::ConfigLayers;
use crate::model::{
    HarnessPermissionCeiling, NativePermissionCeiling, ProfilePatch, RawFailoverElement,
    default_cli_protocol_for_harness,
};

/// One resolved named profile along with its profile-level sandbox defaults,
/// sandbox ceiling, and explicit-harness admission metadata.
#[derive(Debug, Clone)]
pub struct ResolvedProfileTarget {
    pub bound: BoundTarget,
    pub sandbox: Option<Sandbox>,
    pub max_sandbox: Option<Sandbox>,
    pub allow_explicit_harness: bool,
}

/// The fully merged config, ready to resolve profiles and failover chains
/// against. A thin wrapper over [`ConfigLayers`] — kept as a separate type
/// so resolution has a stable, minimal surface independent of how many
/// layers were merged to produce it.
#[derive(Debug, Clone, Default)]
pub struct ResolvedConfig {
    pub providers: ProviderRegistry,
    pub profiles: BTreeMap<String, ProfilePatch>,
    pub native_permission_ceilings: Vec<NativePermissionCeiling>,
    pub harness_permission_ceilings: Vec<HarnessPermissionCeiling>,
    /// Explicit USD-per-1,000,000-token rates. Models absent from this map
    /// have no price; dispatch must not substitute a built-in or zero.
    pub model_rates: BTreeMap<String, vyane_core::ModelTokenRate>,
}

impl From<ConfigLayers> for ResolvedConfig {
    fn from(layers: ConfigLayers) -> Self {
        Self {
            providers: layers.providers,
            profiles: layers.profiles,
            native_permission_ceilings: layers.native_permission_ceilings,
            harness_permission_ceilings: layers.harness_permission_ceilings,
            model_rates: layers.model_rates,
        }
    }
}

impl ResolvedConfig {
    fn profile(&self, name: &str) -> Result<&ProfilePatch> {
        self.profiles.get(name).ok_or_else(|| {
            VyaneError::new(ErrorKind::NotFound, format!("unknown profile `{name}`"))
        })
    }

    /// Resolve one profile by name into a [`BoundTarget`], reading each
    /// target's API key from the real process environment. Does not follow
    /// `failover` — see [`Self::resolve_failover`] for chain resolution.
    pub fn resolve_profile(&self, name: &str) -> Result<BoundTarget> {
        self.resolve_profile_with(name, &real_env_lookup)
    }

    /// Resolve a profile's full failover chain: the profile itself first,
    /// followed by each `failover` element, **in order**, each fully and
    /// independently resolved. A model id is never carried from one element
    /// to the next — every element either names a profile (which resolves
    /// its own provider/model pair from its own config) or pins its own
    /// `provider/model` pair directly.
    pub fn resolve_failover(&self, name: &str) -> Result<Vec<BoundTarget>> {
        self.resolve_failover_with(name, &real_env_lookup)
    }

    /// Resolve one profile by name into a [`ResolvedProfileTarget`], preserving
    /// its `sandbox`, `max_sandbox`, and `allow_explicit_harness` metadata.
    pub fn resolve_profile_target(&self, name: &str) -> Result<ResolvedProfileTarget> {
        self.resolve_profile_target_with(name, &real_env_lookup)
    }

    /// Same as [`Self::resolve_profile_target`], with an injected env lookup.
    pub fn resolve_profile_target_with(
        &self,
        name: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<ResolvedProfileTarget> {
        let patch = self.profile(name)?;
        self.resolve_profile_patch_target(patch, name, env_lookup)
    }

    /// Resolve a profile's full failover chain together with the primary
    /// profile's [`ResolvedProfileTarget`] metadata.
    pub fn resolve_failover_targets_with(
        &self,
        name: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(ResolvedProfileTarget, Vec<BoundTarget>)> {
        let patch = self.profile(name)?;
        let mut primary = self.resolve_profile_patch_target(patch, name, env_lookup)?;
        let mut chain = vec![primary.bound.clone()];

        if let Some(elements) = &patch.failover {
            for element in elements {
                let bound = match element {
                    RawFailoverElement::ProfileName(profile_name) => {
                        let leg = self.resolve_profile_target_with(profile_name, env_lookup)?;
                        if let Some(leg_ceiling) = leg.max_sandbox {
                            primary.max_sandbox = Some(
                                primary
                                    .max_sandbox
                                    .map_or(leg_ceiling, |cur| cur.restrict_with(leg_ceiling)),
                            );
                        }
                        leg.bound
                    }
                    RawFailoverElement::ProviderModel { provider, model } => self
                        .resolve_provider_model(
                            provider,
                            model,
                            &gen_params_from_patch(patch),
                            env_lookup,
                        )?,
                };
                chain.push(bound);
            }
        }
        Ok((primary, chain))
    }

    /// Same as [`Self::resolve_profile`], but reads API keys through an
    /// injected lookup instead of the real process environment. Lets tests
    /// exercise resolution deterministically without mutating process-global
    /// state, which the 2024 edition makes `unsafe` and which would race
    /// across parallel test threads.
    pub fn resolve_profile_with(
        &self,
        name: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<BoundTarget> {
        Ok(self.resolve_profile_target_with(name, env_lookup)?.bound)
    }

    /// Same as [`Self::resolve_failover`], with an injected env lookup.
    pub fn resolve_failover_with(
        &self,
        name: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Vec<BoundTarget>> {
        Ok(self.resolve_failover_targets_with(name, env_lookup)?.1)
    }

    fn resolve_profile_patch_target(
        &self,
        patch: &ProfilePatch,
        profile_name: &str,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<ResolvedProfileTarget> {
        if let (Some(sandbox), Some(max_sandbox)) = (patch.sandbox, patch.max_sandbox)
            && !sandbox.is_within(max_sandbox)
        {
            return Err(VyaneError::new(
                ErrorKind::Config,
                format!(
                    "profile `{profile_name}` sandbox `{sandbox}` exceeds its configured \
                     max_sandbox `{max_sandbox}`"
                ),
            ));
        }

        let harness = parse_harness(patch.harness.as_deref(), profile_name)?;
        if harness.is_none() && patch.protocol_is_cli && patch.protocol.is_none() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                format!(
                    "profile `{profile_name}` declares `protocol = \"cli\"` and cannot run \
                     without a CLI harness (`harness = \"none\"`)"
                ),
            ));
        }
        let provider_id = match patch
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(id) => id,
            None if harness.is_some() => "local",
            None => {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    format!("profile `{profile_name}` has no `provider` set"),
                ));
            }
        };

        let (protocol, model, endpoint) = match self.providers.get(provider_id) {
            Ok(provider) => {
                let protocol = match (patch.protocol, patch.protocol_is_cli, harness.as_ref()) {
                    (Some(explicit), _, _) => explicit,
                    (None, true, Some(kind)) => default_cli_protocol_for_harness(kind),
                    _ => provider.protocol,
                };
                let model = provider.resolve_model(patch.primary_model())?;
                let endpoint = provider.resolve_endpoint_with(env_lookup)?;
                (protocol, model, endpoint)
            }
            Err(not_found) => {
                if provider_id == "local" {
                    let Some(ref kind) = harness else {
                        return Err(VyaneError::new(
                            ErrorKind::Config,
                            format!(
                                "profile `{profile_name}` uses `provider = \"local\"` without an \
                                 HTTP endpoint and cannot run without a CLI harness"
                            ),
                        ));
                    };
                    let protocol = patch
                        .protocol
                        .unwrap_or_else(|| default_cli_protocol_for_harness(kind));
                    let model = patch
                        .primary_model()
                        .cloned()
                        .unwrap_or_else(|| ModelId::new(""));
                    let endpoint = Endpoint {
                        base_url: String::new(),
                        auth: None,
                    };
                    (protocol, model, endpoint)
                } else {
                    return Err(not_found);
                }
            }
        };

        patch.validate_model_allowed(profile_name, &model)?;

        let params = gen_params_from_patch(patch);
        let transport = transport_for(&harness);
        if transport == AdapterTransport::DirectHttp {
            reject_blank_direct_http_base_url(
                &format!("profile `{profile_name}`"),
                &endpoint.base_url,
            )?;
        }

        let effective_max_sandbox = match (
            patch.max_sandbox,
            patch.sandbox,
            patch.allows_explicit_harness(),
        ) {
            (Some(max), _, _) => Some(max),
            (None, Some(default_sandbox), _) => Some(default_sandbox),
            (None, None, true) => Some(Sandbox::ReadOnly),
            (None, None, false) => None,
        };

        Ok(ResolvedProfileTarget {
            bound: BoundTarget {
                target: Target {
                    provider: vyane_core::ProviderId::new(provider_id.to_string()),
                    protocol,
                    harness,
                    model,
                },
                transport,
                endpoint: Some(endpoint),
                params,
            },
            sandbox: patch.sandbox,
            max_sandbox: effective_max_sandbox,
            allow_explicit_harness: patch.allows_explicit_harness(),
        })
    }

    /// Resolve a `provider/model` pair directly (used for failover elements
    /// that pin a provider/model rather than naming a profile). A bare
    /// `provider/model` string carries no protocol/harness of its own, so it
    /// resolves to the pinned provider's declared protocol with no harness
    /// (direct HTTP) — matching `profiles.example.toml`'s usage
    /// (`"openai/a-fast-openai-model"` as a direct-chat failover leg) — and
    /// inherits the resolving profile's generation params.
    fn resolve_provider_model(
        &self,
        provider_id: &str,
        model: &ModelId,
        params: &GenParams,
        env_lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<BoundTarget> {
        let provider = self.providers.get(provider_id)?;
        let resolved_model = provider.resolve_model(Some(model))?;
        let endpoint = provider.resolve_endpoint_with(env_lookup)?;
        reject_blank_direct_http_base_url(
            &format!("provider `{provider_id}`"),
            &endpoint.base_url,
        )?;
        Ok(BoundTarget {
            target: Target {
                provider: vyane_core::ProviderId::new(provider_id.to_string()),
                protocol: provider.protocol,
                harness: None,
                model: resolved_model,
            },
            transport: AdapterTransport::DirectHttp,
            endpoint: Some(endpoint),
            params: params.clone(),
        })
    }

    /// Build the `EnvPolicy` for a harness `BoundTarget`: `mode` defaults to
    /// `Scrub` (per `vyane_core::EnvPolicy::default`), and `inject` is
    /// filled from the target's provider's `env_inject` rules. Returns
    /// `None` for direct-HTTP targets, since only harness runs need a child
    /// environment.
    pub fn env_policy_for(&self, bound: &BoundTarget) -> Result<Option<EnvPolicy>> {
        if bound.target.harness.is_none() {
            return Ok(None);
        }
        let provider = match self.providers.get(bound.target.provider.as_str()) {
            Ok(provider) => provider,
            Err(_) if bound.target.provider.as_str() == "local" => {
                return Ok(Some(EnvPolicy::scrubbed()));
            }
            Err(err) => return Err(err),
        };
        let endpoint = bound
            .endpoint
            .as_ref()
            .ok_or_else(|| VyaneError::new(ErrorKind::Config, "harness target has no endpoint"))?;
        let inject = provider.env_injections(endpoint, &bound.target.model);
        Ok(Some(EnvPolicy {
            inject,
            ..EnvPolicy::scrubbed()
        }))
    }
}

fn real_env_lookup(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Parse a `[profiles.<name>].harness` value into `Option<HarnessKind>`.
/// `"none"` or the field being absent both mean direct HTTP with no
/// harness; any other string names a harness kind.
///
/// Harness kinds are matched case-sensitively against their lowercase
/// canonical forms (see `vyane_core::HarnessKind`). A capitalized value such
/// as `harness = "None"` would otherwise fall through to `Other("None")` and
/// silently route to a `CliWrap` of a harness that does not exist, so any
/// non-lowercase value is rejected as a config error rather than misread.
fn parse_harness(raw: Option<&str>, profile_name: &str) -> Result<Option<HarnessKind>> {
    let raw = match raw {
        None | Some("none") => return Ok(None),
        Some(other) => other,
    };
    if raw.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(VyaneError::new(
            ErrorKind::Config,
            format!(
                "profile `{profile_name}` has `harness = \"{raw}\"`: harness values must be \
                 lowercase (use `claude-code`, `codex-cli`, `opencode`, or `none` for direct HTTP)"
            ),
        ));
    }
    Ok(Some(HarnessKind::from(raw)))
}

/// A direct-HTTP target whose base URL is empty or only whitespace has no
/// endpoint. The stored string is left unchanged; trimming it would make a
/// harness profile see a different value than the one the user wrote.
fn reject_blank_direct_http_base_url(context: &str, base_url: &str) -> Result<()> {
    if base_url.trim().is_empty() {
        return Err(VyaneError::config(format!(
            "{context} has no HTTP endpoint (empty base_url)"
        )));
    }
    Ok(())
}

fn transport_for(harness: &Option<HarnessKind>) -> AdapterTransport {
    match harness {
        Some(_) => AdapterTransport::CliWrap,
        None => AdapterTransport::DirectHttp,
    }
}

fn gen_params_from_patch(patch: &ProfilePatch) -> GenParams {
    let mut params = GenParams::default();
    if let Some(p) = &patch.params {
        p.apply_over(&mut params);
    }
    params
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::RawRoot;
    use vyane_core::{AdapterTransport, Effort, Protocol, ProviderId, Secret};

    fn config_from_toml(src: &str) -> ResolvedConfig {
        let root: RawRoot = toml::from_str(src).unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge(&root).unwrap();
        layers.into()
    }

    const BASE_TOML: &str = r#"
        [providers.anthropic]
        base_url      = "https://api.anthropic.example"
        api_key_env   = "VYANE_RESOLVE_TEST_ANTHROPIC_KEY"
        auth_style    = "x_api_key"
        protocol      = "anthropic_messages"
        default_model = "a-capable-anthropic-model"

        [providers.openai]
        base_url      = "https://api.openai.example/v1"
        api_key_env   = "VYANE_RESOLVE_TEST_OPENAI_KEY"
        auth_style    = "bearer"
        protocol      = "openai_chat"
        default_model = "a-fast-openai-model"

        [providers.some-relay]
        base_url      = "https://relay.example/v1"
        api_key_env   = "VYANE_RESOLVE_TEST_RELAY_KEY"
        auth_style    = "bearer"
        protocol      = "openai_chat"
        default_model = "relay-hosted-model"

        [providers.anthropic.env_inject]
        ANTHROPIC_BASE_URL = "base_url"
        ANTHROPIC_API_KEY  = "api_key"
        ANTHROPIC_MODEL    = "model"

        [profiles.review]
        provider = "anthropic"
        protocol = "anthropic_messages"
        harness  = "none"
        model    = "a-capable-anthropic-model"

        [profiles.review.params]
        effort = "high"

        [profiles.builder]
        provider = "anthropic"
        protocol = "anthropic_messages"
        harness  = "claude-code"
        model    = "a-capable-anthropic-model"
        sandbox  = "write"

        [profiles.resilient-review]
        provider = "anthropic"
        protocol = "anthropic_messages"
        harness  = "none"
        model    = "a-capable-anthropic-model"
        failover = ["review", "some-relay/relay-hosted-model", "openai/a-fast-openai-model"]
    "#;

    /// A deterministic fake lookup standing in for the process environment
    /// in tests: every `*_KEY` env var named in `BASE_TOML` resolves to a
    /// fixed test secret, so resolution succeeds without touching real
    /// process env.
    fn fake_env(name: &str) -> Option<String> {
        match name {
            "VYANE_RESOLVE_TEST_ANTHROPIC_KEY" => Some("sk-ant-test".to_string()),
            "VYANE_RESOLVE_TEST_OPENAI_KEY" => Some("sk-openai-test".to_string()),
            "VYANE_RESOLVE_TEST_RELAY_KEY" => Some("sk-relay-test".to_string()),
            _ => None,
        }
    }

    #[test]
    fn harness_none_profile_resolves_to_direct_http() {
        let config = config_from_toml(BASE_TOML);
        let bound = config.resolve_profile_with("review", &fake_env).unwrap();
        assert_eq!(bound.transport, AdapterTransport::DirectHttp);
        assert_eq!(bound.target.harness, None);
        assert_eq!(bound.target.provider, ProviderId::new("anthropic"));
        assert_eq!(
            bound.target.model,
            ModelId::new("a-capable-anthropic-model")
        );
        assert_eq!(bound.params.effort, Some(Effort::High));
    }

    #[test]
    fn harness_claude_code_profile_resolves_to_cli_wrap() {
        let config = config_from_toml(BASE_TOML);
        let bound = config.resolve_profile_with("builder", &fake_env).unwrap();
        assert_eq!(bound.transport, AdapterTransport::CliWrap);
        assert_eq!(bound.target.harness, Some(HarnessKind::ClaudeCode));
    }

    #[test]
    fn whitespace_only_base_url_is_missing_for_direct_http_and_kept_for_harness() {
        let config = config_from_toml(
            r#"
            [providers.blank]
            base_url = "   "
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "m"

            [providers.padded]
            base_url = " https://api.example.invalid/v1 "
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "m"

            [profiles.direct]
            provider = "blank"
            harness = "none"
            model = "m"

            [profiles.harness]
            provider = "blank"
            harness = "claude-code"
            model = "m"

            [profiles.padded]
            provider = "padded"
            harness = "none"
            model = "m"

            [profiles.leg]
            provider = "padded"
            harness = "none"
            model = "m"
            failover = ["blank/m"]
            "#,
        );

        let missing = config
            .resolve_profile_with("direct", &|_| None)
            .expect_err("whitespace-only direct HTTP base URL");
        assert_eq!(missing.kind, ErrorKind::Config);
        let text = missing.to_string();
        assert!(text.contains("profile `direct`"), "{text}");
        assert!(text.contains("empty base_url"), "{text}");
        assert!(!text.contains("   "), "{text}");

        let harness = config.resolve_profile_with("harness", &|_| None).unwrap();
        assert_eq!(harness.transport, AdapterTransport::CliWrap);
        assert_eq!(harness.endpoint.expect("endpoint").base_url, "   ");

        let padded = config.resolve_profile_with("padded", &|_| None).unwrap();
        assert_eq!(padded.transport, AdapterTransport::DirectHttp);
        assert_eq!(
            padded.endpoint.expect("endpoint").base_url,
            " https://api.example.invalid/v1 "
        );

        let leg = config
            .resolve_failover_with("leg", &|_| None)
            .expect_err("whitespace failover leg");
        let leg_text = leg.to_string();
        assert!(leg_text.contains("provider `blank`"), "{leg_text}");
        assert!(leg_text.contains("empty base_url"), "{leg_text}");
    }

    #[test]
    fn resolve_profile_unknown_name_is_not_found() {
        let config = config_from_toml(BASE_TOML);
        let err = config
            .resolve_profile_with("does-not-exist", &fake_env)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound);
    }

    #[test]
    fn resolve_endpoint_missing_env_var_error_names_it() {
        let config = config_from_toml(BASE_TOML);
        // Lookup that always returns None simulates every env var unset.
        let err = config
            .resolve_profile_with("review", &|_| None)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(
            err.message.contains("VYANE_RESOLVE_TEST_ANTHROPIC_KEY"),
            "error must name the exact env var: {}",
            err.message
        );
    }

    #[test]
    fn failover_chain_resolves_each_element_fully_and_independently() {
        let config = config_from_toml(BASE_TOML);
        let chain = config
            .resolve_failover_with("resilient-review", &fake_env)
            .unwrap();

        // Primary + 3 failover legs = 4 targets, in order.
        assert_eq!(chain.len(), 4);

        assert_eq!(chain[0].target.provider, ProviderId::new("anthropic"));
        assert_eq!(
            chain[0].target.model,
            ModelId::new("a-capable-anthropic-model")
        );
        assert_eq!(chain[0].target.protocol, Protocol::AnthropicMessages);

        // Leg 2 names the "review" profile again — same provider/model.
        assert_eq!(chain[1].target.provider, ProviderId::new("anthropic"));
        assert_eq!(
            chain[1].target.model,
            ModelId::new("a-capable-anthropic-model")
        );
        assert_eq!(chain[1].target.protocol, Protocol::AnthropicMessages);

        // Leg 3 pins some-relay/relay-hosted-model directly.
        assert_eq!(chain[2].target.provider, ProviderId::new("some-relay"));
        assert_eq!(chain[2].target.model, ModelId::new("relay-hosted-model"));
        assert_eq!(chain[2].target.protocol, Protocol::OpenaiChat);

        // Leg 4 pins openai/a-fast-openai-model directly.
        assert_eq!(chain[3].target.provider, ProviderId::new("openai"));
        assert_eq!(chain[3].target.model, ModelId::new("a-fast-openai-model"));
        assert_eq!(chain[3].target.protocol, Protocol::OpenaiChat);

        // Model-leak assertion: every element's model is paired only with
        // its own provider — no element carries another element's model.
        for bound in &chain {
            let expected_model = match bound.target.provider.as_str() {
                "anthropic" => "a-capable-anthropic-model",
                "some-relay" => "relay-hosted-model",
                "openai" => "a-fast-openai-model",
                other => panic!("unexpected provider in chain: {other}"),
            };
            assert_eq!(bound.target.model, ModelId::new(expected_model));
        }
    }

    #[test]
    fn env_policy_for_harness_target_fills_inject_from_provider_rules() {
        let config = config_from_toml(BASE_TOML);
        let bound = config.resolve_profile_with("builder", &fake_env).unwrap();
        let policy = config
            .env_policy_for(&bound)
            .unwrap()
            .expect("harness target must produce a policy");
        assert_eq!(
            policy.inject.get("ANTHROPIC_BASE_URL").map(Secret::expose),
            Some("https://api.anthropic.example")
        );
        assert_eq!(
            policy.inject.get("ANTHROPIC_API_KEY").map(Secret::expose),
            Some("sk-ant-test")
        );
        assert_eq!(
            policy.inject.get("ANTHROPIC_MODEL").map(Secret::expose),
            Some("a-capable-anthropic-model")
        );
        assert_eq!(policy.mode, vyane_core::InheritMode::Scrub);
    }

    #[test]
    fn env_policy_for_direct_http_target_is_none() {
        let config = config_from_toml(BASE_TOML);
        let bound = config.resolve_profile_with("review", &fake_env).unwrap();
        assert!(config.env_policy_for(&bound).unwrap().is_none());
    }

    #[test]
    fn capitalized_harness_value_is_rejected_not_silently_other() {
        // `harness = "None"` must surface as a clear config error, not silently
        // become `Other("None")` routed to a CliWrap of a non-existent harness.
        let toml_src = r#"
            [providers.anthropic]
            base_url      = "https://api.anthropic.example"
            api_key_env   = "VYANE_RESOLVE_TEST_ANTHROPIC_KEY"
            auth_style    = "x_api_key"
            protocol      = "anthropic_messages"
            default_model = "a-capable-anthropic-model"

            [profiles.capital-harness]
            provider = "anthropic"
            protocol = "anthropic_messages"
            harness  = "None"
            model    = "a-capable-anthropic-model"
        "#;
        let config = config_from_toml(toml_src);
        let err = config
            .resolve_profile_with("capital-harness", &fake_env)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(
            err.message.contains("None"),
            "error must name the offending harness value: {}",
            err.message
        );
    }

    #[test]
    fn profile_referencing_a_missing_provider_is_not_found() {
        let toml_src = r#"
            [providers.anthropic]
            base_url      = "https://api.anthropic.example"
            api_key_env   = "VYANE_RESOLVE_TEST_ANTHROPIC_KEY"
            auth_style    = "x_api_key"
            protocol      = "anthropic_messages"
            default_model = "a-capable-anthropic-model"

            [profiles.dangling]
            provider = "no-such-provider"
            protocol = "anthropic_messages"
            harness  = "none"
            model    = "a-capable-anthropic-model"
        "#;
        let config = config_from_toml(toml_src);
        let err = config
            .resolve_profile_with("dangling", &fake_env)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound);
        assert!(
            err.message.contains("no-such-provider"),
            "error must name the missing provider: {}",
            err.message
        );
    }

    #[test]
    fn profile_omitting_protocol_falls_back_to_provider_protocol() {
        // The profile below sets no `protocol`; resolution must take it from
        // the provider's declared `protocol = "openai_chat"`.
        let toml_src = r#"
            [providers.openai]
            base_url      = "https://api.openai.example/v1"
            api_key_env   = "VYANE_RESOLVE_TEST_OPENAI_KEY"
            auth_style    = "bearer"
            protocol      = "openai_chat"
            default_model = "a-fast-openai-model"

            [profiles.no-protocol]
            provider = "openai"
            harness  = "none"
            model    = "a-fast-openai-model"
        "#;
        let config = config_from_toml(toml_src);
        let bound = config
            .resolve_profile_with("no-protocol", &fake_env)
            .unwrap();
        assert_eq!(bound.target.protocol, Protocol::OpenaiChat);
        assert_eq!(bound.transport, AdapterTransport::DirectHttp);
    }

    #[test]
    fn resolve_profile_target_preserves_sandbox_allow_explicit_harness_and_local_cli_protocol() {
        let config = config_from_toml(
            r#"
            [profiles.local-agy]
            provider = "local"
            protocol = "cli"
            harness = "agy"
            model = "gemini-review"
            sandbox = "read-only"
            max_sandbox = "read-only"
            allow_explicit_harness = true
            allowed_models = ["gemini-review", "gemini-fast"]

            [profiles.local-grok]
            provider = "local"
            protocol = "cli"
            harness = "grok-build"
            model = "grok-code"
            sandbox = "write"
            allow_explicit_harness = true
            "#,
        );

        let agy = config
            .resolve_profile_target_with("local-agy", &|_| None)
            .expect("implicit local + protocol=cli profile must resolve");
        assert_eq!(agy.bound.transport, AdapterTransport::CliWrap);
        assert_eq!(agy.bound.target.provider, ProviderId::new("local"));
        assert_eq!(agy.bound.target.protocol, Protocol::Gemini);
        assert_eq!(agy.bound.target.harness, Some(HarnessKind::from("agy")));
        assert_eq!(agy.bound.target.model, ModelId::new("gemini-review"));
        assert_eq!(agy.sandbox, Some(Sandbox::ReadOnly));
        assert_eq!(agy.max_sandbox, Some(Sandbox::ReadOnly));
        assert!(agy.allow_explicit_harness);

        let grok = config
            .resolve_profile_target_with("local-grok", &|_| None)
            .unwrap();
        assert_eq!(grok.sandbox, Some(Sandbox::Write));
        assert_eq!(grok.bound.target.protocol, Protocol::OpenaiResponses);
        assert!(grok.allow_explicit_harness);
    }

    #[test]
    fn resolve_profile_rejects_sandbox_exceeding_profile_max_sandbox_and_disallowed_model() {
        let bad_sandbox = config_from_toml(
            r#"
            [profiles.contradictory]
            provider = "local"
            protocol = "cli"
            harness = "grok-build"
            model = "grok-code"
            sandbox = "full"
            max_sandbox = "write"
            "#,
        );
        let err = bad_sandbox
            .resolve_profile_target_with("contradictory", &|_| None)
            .expect_err("profile sandbox > max_sandbox must fail closed");
        assert_eq!(err.kind, ErrorKind::Config);

        let bad_model = config_from_toml(
            r#"
            [profiles.locked]
            provider = "local"
            protocol = "cli"
            harness = "agy"
            model = "unlisted-model"
            allowed_models = ["gemini-review"]
            "#,
        );
        let err = bad_model
            .resolve_profile_target_with("locked", &|_| None)
            .expect_err("model outside allowed_models must fail closed");
        assert_eq!(err.kind, ErrorKind::Config);
    }

    #[test]
    fn must_2_profile_sandbox_acts_as_ceiling_when_max_sandbox_omitted_and_explicit_defaults_to_readonly()
     {
        let config = config_from_toml(
            r#"
            [profiles.ro-no-max]
            harness = "opencode"
            model = "oc-model"
            sandbox = "read-only"
            allow_explicit_harness = true

            [profiles.explicit-bare]
            harness = "opencode"
            model = "oc-model"
            allow_explicit_harness = true

            [profiles.ro-max-write]
            harness = "opencode"
            model = "oc-model"
            sandbox = "read-only"
            max_sandbox = "write"
            allow_explicit_harness = true
            "#,
        );

        let ro = config
            .resolve_profile_target_with("ro-no-max", &|_| None)
            .unwrap();
        assert_eq!(ro.sandbox, Some(Sandbox::ReadOnly));
        assert_eq!(ro.max_sandbox, Some(Sandbox::ReadOnly));

        let bare = config
            .resolve_profile_target_with("explicit-bare", &|_| None)
            .unwrap();
        assert_eq!(bare.sandbox, None);
        assert_eq!(bare.max_sandbox, Some(Sandbox::ReadOnly));

        let burst = config
            .resolve_profile_target_with("ro-max-write", &|_| None)
            .unwrap();
        assert_eq!(burst.sandbox, Some(Sandbox::ReadOnly));
        assert_eq!(burst.max_sandbox, Some(Sandbox::Write));
    }

    #[test]
    fn medium_1_failover_profile_leg_narrows_effective_max_sandbox_monotonically() {
        let config = config_from_toml(
            r#"
            [providers.http-prov]
            base_url = "https://api.example.invalid/v1"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "m-http"

            [profiles.ro-backup]
            harness = "codex-cli"
            model = "codex-m"
            max_sandbox = "read-only"

            [profiles.write-backup]
            harness = "claude-code"
            model = "claude-m"
            sandbox = "write"

            [profiles.uncapped-with-ro-failover]
            provider = "http-prov"
            protocol = "openai_chat"
            harness = "none"
            model = "m-http"
            failover = ["ro-backup"]

            [profiles.full-with-write-and-ro-failover]
            harness = "codex-cli"
            model = "codex-m"
            max_sandbox = "full"
            failover = ["write-backup", "ro-backup"]
            "#,
        );

        let (uncapped_meta, uncapped_chain) = config
            .resolve_failover_targets_with("uncapped-with-ro-failover", &|_| None)
            .unwrap();
        assert_eq!(uncapped_chain.len(), 2);
        assert_eq!(
            uncapped_meta.max_sandbox,
            Some(Sandbox::ReadOnly),
            "uncapped primary with read-only failover leg must narrow max_sandbox to ReadOnly"
        );

        let (full_meta, full_chain) = config
            .resolve_failover_targets_with("full-with-write-and-ro-failover", &|_| None)
            .unwrap();
        assert_eq!(full_chain.len(), 3);
        assert_eq!(
            full_meta.max_sandbox,
            Some(Sandbox::ReadOnly),
            "full primary must narrow monotonically across all named failover legs"
        );
    }
}
