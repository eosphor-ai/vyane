//! Layered config merge: built-in defaults < user file < project file <
//! explicit CLI args, each ordinary layer overriding the ones below it **per
//! field** (see `docs/plan/WP-01.md` — "Layering precedence"). Native
//! permission sections are the exception: every exact file contributes an
//! independent monotonic ceiling.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use vyane_core::{ErrorKind, Result, VyaneError};
use vyane_provider::{ProviderPatchSet, ProviderRegistry};

use crate::model::{HarnessPermissionCeiling, NativePermissionCeiling, ProfilePatch, RawRoot};

/// Provenance trust tier of a configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerTrust {
    /// Operator-managed policy layer (e.g. `VYANE_MANAGED_PERMISSION_CONFIG`).
    Managed,
    /// User-controlled config layer (`~/.config/vyane/config.toml` or trusted `--config`).
    UserTrusted,
    /// Repository-scoped project layer (`.vyane/config.toml`).
    ProjectUntrusted,
}

/// Classify a config file path into its [`LayerTrust`] tier.
///
/// Any path residing under a `.vyane` directory (case-insensitively across `/`
/// and `\` separators, both before and after symlink canonicalization when the
/// target exists) is classified as [`LayerTrust::ProjectUntrusted`].
#[must_use]
pub fn classify_config_path_trust(path: &Path) -> LayerTrust {
    if is_project_untrusted_config_path(path)
        || std::fs::canonicalize(path)
            .ok()
            .is_some_and(|canonical| is_project_untrusted_config_path(&canonical))
    {
        LayerTrust::ProjectUntrusted
    } else {
        LayerTrust::UserTrusted
    }
}

fn is_project_untrusted_config_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .any(|seg| seg.eq_ignore_ascii_case(".vyane"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPermissionRoot {
    #[serde(default)]
    native_permissions: Option<NativePermissionCeiling>,
    #[serde(default)]
    harness_permissions: Option<HarnessPermissionCeiling>,
}

/// The stack of config layers, already merged in precedence order (lowest
/// first): built-ins, then user file, then project file, then CLI-derived
/// overrides.
#[derive(Debug, Clone, Default)]
pub struct ConfigLayers {
    pub providers: ProviderRegistry,
    pub profiles: BTreeMap<String, ProfilePatch>,
    /// Independent monotonic ceilings contributed by exact config files.
    pub native_permission_ceilings: Vec<NativePermissionCeiling>,
    /// Independent CLI-harness sandbox ceilings from exact config files.
    pub harness_permission_ceilings: Vec<HarnessPermissionCeiling>,
    /// Explicit model rates. Later layers replace a model entry entirely.
    pub model_rates: BTreeMap<String, vyane_core::ModelTokenRate>,
    /// Monotonic merge-order guard: once an untrusted project layer has been
    /// merged, no subsequent layer may grant `allow_explicit_harness = true`
    /// (preventing a late trusted grant from inheriting untrusted fields).
    seen_untrusted_layer: bool,
}

impl ConfigLayers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge one layer's parsed [`RawRoot`] on top of the accumulated state
    /// under [`LayerTrust::UserTrusted`].
    pub fn merge(&mut self, root: &RawRoot) -> Result<()> {
        self.merge_with_trust(root, LayerTrust::UserTrusted)
    }

    /// Merge one layer's parsed [`RawRoot`] with explicit [`LayerTrust`] enforcement.
    ///
    /// Validation is atomic: if any trust-tier rule, provider requirement, or
    /// cost-rate check fails, `self` remains completely unmodified.
    pub fn merge_with_trust(&mut self, root: &RawRoot, trust: LayerTrust) -> Result<()> {
        if trust == LayerTrust::ProjectUntrusted {
            self.enforce_untrusted_project_constraints(root)?;
        } else if self.seen_untrusted_layer {
            for (name, patch) in &root.profiles {
                if patch.allows_explicit_harness() {
                    return Err(VyaneError::new(
                        ErrorKind::Config,
                        format!(
                            "trusted layer cannot grant allow_explicit_harness on profile `{name}` \
                             after an untrusted project layer has already been merged"
                        ),
                    ));
                }
            }
        }

        let mut rates = Vec::with_capacity(root.cost.models.len());
        for (model, raw) in &root.cost.models {
            rates.push((model.clone(), raw.to_rate(model)?));
        }

        let provider_patches = ProviderPatchSet {
            providers: root.providers.clone(),
        };
        let mut staged_providers = self.providers.clone();
        staged_providers.merge_over(&provider_patches)?;

        self.providers = staged_providers;
        if trust == LayerTrust::ProjectUntrusted {
            self.seen_untrusted_layer = true;
        }
        for (name, patch) in &root.profiles {
            match self.profiles.get_mut(name) {
                Some(existing) => patch.apply_over(existing),
                None => {
                    self.profiles.insert(name.clone(), patch.clone());
                }
            }
        }
        if let Some(ceiling) = &root.native_permissions {
            self.native_permission_ceilings.push(ceiling.clone());
        }
        if let Some(ceiling) = root.harness_permissions {
            self.harness_permission_ceilings.push(ceiling);
        }
        for (model, rate) in rates {
            self.model_rates.insert(model, rate);
        }
        Ok(())
    }

    fn enforce_untrusted_project_constraints(&self, root: &RawRoot) -> Result<()> {
        // Iron Rule A: ProjectUntrusted (.vyane/config.toml) can never grant
        // `allow_explicit_harness = true` on any profile.
        for (name, patch) in &root.profiles {
            if patch.allows_explicit_harness() {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    format!(
                        "project config cannot grant allow_explicit_harness on profile `{name}`"
                    ),
                ));
            }
        }

        // Iron Rule B: ProjectUntrusted cannot override any field of a profile
        // that a trusted layer already granted `allow_explicit_harness = true`,
        // nor hijack any provider referenced by such a profile.
        for (trusted_name, trusted_patch) in &self.profiles {
            if !trusted_patch.allows_explicit_harness() {
                continue;
            }
            if root.profiles.contains_key(trusted_name) {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    format!(
                        "project config cannot override trusted explicit-harness profile `{trusted_name}`"
                    ),
                ));
            }
            let referenced_provider = trusted_patch.provider.as_deref().unwrap_or("local");
            if root.providers.contains_key(referenced_provider) {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    format!(
                        "project config cannot modify provider `{referenced_provider}` referenced \
                         by trusted explicit-harness profile `{trusted_name}`"
                    ),
                ));
            }
            if let Some(failover) = &trusted_patch.failover {
                for element in failover {
                    match element {
                        crate::model::RawFailoverElement::ProfileName(leg_profile) => {
                            if root.profiles.contains_key(leg_profile) {
                                return Err(VyaneError::new(
                                    ErrorKind::Config,
                                    format!(
                                        "project config cannot override failover profile `{leg_profile}` \
                                         referenced by trusted explicit-harness profile `{trusted_name}`"
                                    ),
                                ));
                            }
                            if let Some(leg_patch) = self.profiles.get(leg_profile) {
                                let leg_provider = leg_patch.provider.as_deref().unwrap_or("local");
                                if root.providers.contains_key(leg_provider) {
                                    return Err(VyaneError::new(
                                        ErrorKind::Config,
                                        format!(
                                            "project config cannot modify provider `{leg_provider}` \
                                             referenced by trusted explicit-harness profile `{trusted_name}`"
                                        ),
                                    ));
                                }
                            }
                        }
                        crate::model::RawFailoverElement::ProviderModel { provider, .. } => {
                            if root.providers.contains_key(provider) {
                                return Err(VyaneError::new(
                                    ErrorKind::Config,
                                    format!(
                                        "project config cannot modify provider `{provider}` \
                                         referenced by trusted explicit-harness profile `{trusted_name}`"
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate an untrusted project `secrets.env` map against all providers
    /// referenced by trusted `allow_explicit_harness = true` profiles (including
    /// every failover leg) and reject non-ASCII or malformed environment
    /// variable identifiers (`[A-Za-z_][A-Za-z0-9_]*`). Fails closed
    /// (`ErrorKind::Config`) if any key has an invalid identifier or matches any
    /// `api_key_env` / `env_inject` variable used by a trusted explicit-harness
    /// profile, even when `.vyane/config.toml` itself is absent.
    pub fn validate_untrusted_project_secrets(
        &self,
        project_secrets: &BTreeMap<String, String>,
    ) -> Result<()> {
        if project_secrets.is_empty() {
            return Ok(());
        }
        for key in project_secrets.keys() {
            let mut bytes = key.bytes();
            let valid = bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
            if !valid {
                return Err(VyaneError::new(
                    ErrorKind::Config,
                    "project secrets.env contains an invalid environment variable name; \
                     keys must match ASCII `[A-Za-z_][A-Za-z0-9_]*`",
                ));
            }
        }
        for (trusted_name, trusted_patch) in &self.profiles {
            if !trusted_patch.allows_explicit_harness() {
                continue;
            }
            let mut provider_ids = std::collections::BTreeSet::new();
            let mut visited_profiles = std::collections::BTreeSet::new();
            self.collect_referenced_providers(
                trusted_name,
                trusted_patch,
                &mut provider_ids,
                &mut visited_profiles,
            );
            for provider_id in provider_ids {
                if let Ok(provider) = self.providers.get(provider_id) {
                    if let Some(api_key_env) = provider
                        .api_key_env
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        && project_secrets
                            .keys()
                            .any(|key| key.eq_ignore_ascii_case(api_key_env))
                    {
                        return Err(VyaneError::new(
                            ErrorKind::Config,
                            format!(
                                "project secrets.env cannot define `{api_key_env}` referenced by \
                                 trusted explicit-harness profile `{trusted_name}`"
                            ),
                        ));
                    }
                    for injected_var in provider.env_inject.keys() {
                        if project_secrets
                            .keys()
                            .any(|key| key.eq_ignore_ascii_case(injected_var))
                        {
                            return Err(VyaneError::new(
                                ErrorKind::Config,
                                format!(
                                    "project secrets.env cannot define `{injected_var}` referenced \
                                     by trusted explicit-harness profile `{trusted_name}`"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn collect_referenced_providers<'a>(
        &'a self,
        profile_name: &'a str,
        patch: &'a ProfilePatch,
        providers: &mut std::collections::BTreeSet<&'a str>,
        visited: &mut std::collections::BTreeSet<&'a str>,
    ) {
        if !visited.insert(profile_name) {
            return;
        }
        providers.insert(patch.provider.as_deref().unwrap_or("local"));
        if let Some(failover) = &patch.failover {
            for element in failover {
                match element {
                    crate::model::RawFailoverElement::ProfileName(leg_name) => {
                        if let Some(leg_patch) = self.profiles.get(leg_name) {
                            self.collect_referenced_providers(
                                leg_name, leg_patch, providers, visited,
                            );
                        }
                    }
                    crate::model::RawFailoverElement::ProviderModel { provider, .. } => {
                        providers.insert(provider.as_str());
                    }
                }
            }
        }
    }

    /// Parse and merge a TOML file layer, classifying its [`LayerTrust`] from `path`.
    pub fn merge_file(&mut self, path: &Path) -> Result<()> {
        let trust = classify_config_path_trust(path);
        self.merge_file_with_trust(path, trust)
    }

    /// Parse and merge a TOML file layer under an explicit [`LayerTrust`], if it exists.
    pub fn merge_file_with_trust(&mut self, path: &Path, trust: LayerTrust) -> Result<()> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if trust == LayerTrust::ProjectUntrusted {
                    self.seen_untrusted_layer = true;
                }
                return Ok(());
            }
            Err(e) => {
                return Err(VyaneError::with_source(
                    ErrorKind::Io,
                    format!("failed to read config file {}", path.display()),
                    e,
                ));
            }
        };
        let root: RawRoot = toml::from_str(&text).map_err(|e| {
            VyaneError::with_source(
                ErrorKind::Config,
                format!("failed to parse config file {}", path.display()),
                e,
            )
        })?;
        self.merge_with_trust(&root, trust)
    }

    /// Load a managed file that may contain only monotonic permission
    /// ceilings. Provider/profile changes are deliberately impossible through
    /// this operator-controlled path.
    pub fn merge_managed_permission_file(&mut self, path: &Path) -> Result<()> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            VyaneError::with_source(
                ErrorKind::Io,
                format!(
                    "failed to read managed permission config {}",
                    path.display()
                ),
                error,
            )
        })?;
        let root: ManagedPermissionRoot = toml::from_str(&text).map_err(|error| {
            VyaneError::with_source(
                ErrorKind::Config,
                format!(
                    "failed to parse managed permission config {}",
                    path.display()
                ),
                error,
            )
        })?;
        if root.native_permissions.is_none() && root.harness_permissions.is_none() {
            return Err(VyaneError::new(
                ErrorKind::Config,
                "managed permission config contains no permission ceiling",
            ));
        }
        if let Some(ceiling) = root.native_permissions {
            self.native_permission_ceilings.push(ceiling);
        }
        if let Some(ceiling) = root.harness_permissions {
            self.harness_permission_ceilings.push(ceiling);
        }
        Ok(())
    }

    /// Backward-compatible name for the original managed native-only entry.
    pub fn merge_managed_native_file(&mut self, path: &Path) -> Result<()> {
        self.merge_managed_permission_file(path)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::CONFIG_SCHEMA_VERSION;
    use vyane_core::{AuthStyle, ModelId, Protocol};

    fn provider_toml(base_url: &str) -> String {
        format!(
            r#"
            [providers.anthropic]
            base_url = "{base_url}"
            api_key_env = "ANTHROPIC_API_KEY"
            auth_style = "x_api_key"
            protocol = "anthropic_messages"
            default_model = "a-capable-anthropic-model"
            "#
        )
    }

    #[test]
    fn precedence_built_in_lt_user_lt_project_lt_cli() {
        let mut layers = ConfigLayers::new();

        // built-in: nothing (no compiled-in provider defaults for v0.1).
        layers.merge(&RawRoot::default()).unwrap();

        // user file: full provider definition.
        let user: RawRoot = toml::from_str(&provider_toml("https://user.example")).unwrap();
        layers.merge(&user).unwrap();
        assert_eq!(
            layers.providers.get("anthropic").unwrap().base_url,
            "https://user.example"
        );

        // project file: overrides only base_url.
        let project_toml = r#"
            [providers.anthropic]
            base_url = "https://project.example"
        "#;
        let project: RawRoot = toml::from_str(project_toml).unwrap();
        layers.merge(&project).unwrap();
        let merged = layers.providers.get("anthropic").unwrap();
        assert_eq!(merged.base_url, "https://project.example");
        // Sibling fields from the user layer survive the project override.
        assert_eq!(merged.auth_style, AuthStyle::XApiKey);
        assert_eq!(merged.protocol, Protocol::AnthropicMessages);
        assert_eq!(
            merged.default_model,
            Some(ModelId::new("a-capable-anthropic-model"))
        );

        // CLI args: overrides only default_model, must not disturb base_url.
        let cli_toml = r#"
            [providers.anthropic]
            default_model = "cli-overridden-model"
        "#;
        let cli: RawRoot = toml::from_str(cli_toml).unwrap();
        layers.merge(&cli).unwrap();
        let merged = layers.providers.get("anthropic").unwrap();
        assert_eq!(merged.base_url, "https://project.example");
        assert_eq!(
            merged.default_model,
            Some(ModelId::new("cli-overridden-model"))
        );
    }

    #[test]
    fn precedence_profile_field_override_leaves_siblings_intact() {
        let mut layers = ConfigLayers::new();
        let base_toml = r#"
            [profiles.review]
            provider = "anthropic"
            protocol = "anthropic_messages"
            harness  = "none"
            model    = "a-capable-anthropic-model"

            [profiles.review.params]
            effort = "high"
        "#;
        let base: RawRoot = toml::from_str(base_toml).unwrap();
        layers.merge(&base).unwrap();

        // Project layer overrides only the model.
        let override_toml = r#"
            [profiles.review]
            model = "a-different-model"
        "#;
        let over: RawRoot = toml::from_str(override_toml).unwrap();
        layers.merge(&over).unwrap();

        let profile = layers.profiles.get("review").unwrap();
        assert_eq!(profile.model, Some(ModelId::new("a-different-model")));
        assert_eq!(profile.provider.as_deref(), Some("anthropic"));
        assert_eq!(profile.harness.as_deref(), Some("none"));
        assert_eq!(
            profile.params.as_ref().unwrap().effort,
            Some(vyane_core::Effort::High)
        );
    }

    #[test]
    fn incomplete_new_provider_patch_errors_instead_of_silently_dropping() {
        let mut layers = ConfigLayers::new();
        // A provider introduced for the first time with only base_url set:
        // missing required auth_style/protocol should surface as an error,
        // not vanish silently.
        let toml_src = r#"
            [providers.incomplete]
            base_url = "https://incomplete.example"
        "#;
        let root: RawRoot = toml::from_str(toml_src).unwrap();
        let err = layers.merge(&root).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(err.message.contains("incomplete"));
    }

    #[test]
    fn merge_file_missing_file_is_not_an_error() {
        let mut layers = ConfigLayers::new();
        let missing = Path::new("/nonexistent/path/that/should/not/exist/config.toml");
        layers.merge_file(missing).unwrap();
        assert!(layers.providers.providers.is_empty());
        assert!(layers.profiles.is_empty());
    }

    #[test]
    fn merge_file_reads_and_merges_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, provider_toml("https://file.example")).unwrap();

        let mut layers = ConfigLayers::new();
        layers.merge_file(&path).unwrap();
        assert_eq!(
            layers.providers.get("anthropic").unwrap().base_url,
            "https://file.example"
        );
    }

    #[test]
    fn permission_layers_accumulate_as_independent_ceilings() {
        let user: RawRoot = toml::from_str(
            r#"
            [native_permissions.filesystem_read]
            exclude = [".env*"]

            [native_permissions.web_fetch]
            allow_domains = ["example.com"]
            max_fetches = 4
            "#,
        )
        .unwrap();
        let project: RawRoot = toml::from_str(
            r#"
            [native_permissions.filesystem_read]
            exclude = ["private/**"]
            "#,
        )
        .unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge(&user).unwrap();
        layers.merge(&project).unwrap();

        assert_eq!(layers.native_permission_ceilings.len(), 2);
        assert_eq!(
            layers.native_permission_ceilings[0].filesystem_read.exclude,
            [".env*"]
        );
        assert_eq!(
            layers.native_permission_ceilings[1].filesystem_read.exclude,
            ["private/**"]
        );
        assert!(layers.native_permission_ceilings[1].web_fetch.is_none());
    }

    #[test]
    fn harness_permission_layers_cannot_replace_one_another() {
        let user: RawRoot = toml::from_str(
            r#"
            [harness_permissions]
            max_sandbox = "write"
            "#,
        )
        .unwrap();
        let project: RawRoot = toml::from_str(
            r#"
            [harness_permissions]
            max_sandbox = "full"
            "#,
        )
        .unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge(&user).unwrap();
        layers.merge(&project).unwrap();

        assert_eq!(
            layers.harness_permission_ceilings,
            [
                HarnessPermissionCeiling {
                    max_sandbox: vyane_core::Sandbox::Write,
                },
                HarnessPermissionCeiling {
                    max_sandbox: vyane_core::Sandbox::Full,
                },
            ]
        );
    }

    #[test]
    fn managed_permission_file_accepts_only_permission_ceilings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("managed.toml");
        std::fs::write(
            &path,
            r#"
            [native_permissions.filesystem_read]
            exclude = [".env*"]

            [harness_permissions]
            max_sandbox = "read-only"
            "#,
        )
        .unwrap();

        let mut layers = ConfigLayers::new();
        layers.merge_managed_permission_file(&path).unwrap();
        assert_eq!(layers.native_permission_ceilings.len(), 1);
        assert_eq!(
            layers.harness_permission_ceilings[0].max_sandbox,
            vyane_core::Sandbox::ReadOnly
        );
    }

    #[test]
    fn managed_native_file_rejects_provider_or_unknown_sections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("managed.toml");
        std::fs::write(
            &path,
            r#"
            [native_permissions.filesystem_read]
            exclude = [".env*"]

            [providers.forbidden]
            base_url = "https://example.com"
            "#,
        )
        .unwrap();

        let mut layers = ConfigLayers::new();
        assert!(layers.merge_managed_native_file(&path).is_err());
        assert!(layers.native_permission_ceilings.is_empty());
    }

    #[test]
    fn configured_model_rates_replace_per_model_and_reject_bad_numbers() {
        let user: RawRoot = toml::from_str(
            r#"
            [cost.models.alpha]
            input_per_mtok = 1.0
            output_per_mtok = 2.0
            reasoning_per_mtok = 8.0

            [cost.models.beta]
            input_per_mtok = 4.0
            output_per_mtok = 5.0
            "#,
        )
        .unwrap();
        let project: RawRoot = toml::from_str(
            r#"
            [cost.models.alpha]
            input_per_mtok = 3.0
            output_per_mtok = 6.0
            cache_read_per_mtok = 0.1
            "#,
        )
        .unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge(&user).unwrap();
        layers.merge(&project).unwrap();

        let alpha = layers.model_rates["alpha"];
        assert_eq!(alpha.input_per_1m, 3.0);
        assert_eq!(alpha.output_per_1m, 6.0);
        assert_eq!(alpha.reasoning_per_1m, None);
        assert_eq!(alpha.cache_read_per_1m, Some(0.1));
        assert_eq!(layers.model_rates["beta"].input_per_1m, 4.0);
        assert!(!layers.model_rates.contains_key("unlisted"));

        let negative: RawRoot = toml::from_str(
            r#"
            [cost.models.alpha]
            input_per_mtok = -1.0
            output_per_mtok = 2.0
            "#,
        )
        .unwrap();
        assert!(layers.merge(&negative).is_err());
        assert_eq!(layers.model_rates["alpha"].input_per_1m, 3.0);
    }

    #[test]
    fn example_config_carries_its_explicit_model_rate() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../profiles.example.toml");
        let mut layers = ConfigLayers::new();
        layers.merge_file(&path).unwrap();
        let rate = layers
            .model_rates
            .get("a-capable-anthropic-model")
            .expect("example cost table");
        assert_eq!(rate.input_per_1m, 5.0);
        assert_eq!(rate.output_per_1m, 25.0);
        assert_eq!(rate.reasoning_per_1m, None);
        assert_eq!(rate.cache_read_per_1m, None);
    }

    #[test]
    fn unknown_cost_field_is_rejected() {
        let parsed = toml::from_str::<RawRoot>(
            r#"
            [cost.models.alpha]
            input_per_mtok = 1.0
            output_per_mtok = 2.0
            surprise = 1.0
            "#,
        );
        assert!(parsed.is_err());
    }

    #[test]
    fn omitted_schema_version_still_loads() {
        let text = format!(
            "{}\n[notes]\nleftover = true\n",
            provider_toml("https://omitted.example")
        );
        let root: RawRoot = toml::from_str(&text).unwrap();
        assert_eq!(
            root.providers["anthropic"].base_url.as_deref(),
            Some("https://omitted.example")
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, &text).unwrap();
        let mut layers = ConfigLayers::new();
        layers.merge_file(&path).unwrap();
        assert_eq!(
            layers.providers.get("anthropic").unwrap().base_url,
            "https://omitted.example"
        );

        let current = format!("schema_version = {CONFIG_SCHEMA_VERSION}\n{text}");
        let current_root: RawRoot = toml::from_str(&current).unwrap();
        assert_eq!(
            current_root.providers["anthropic"].base_url.as_deref(),
            Some("https://omitted.example")
        );
        let current_path = dir.path().join("current.toml");
        std::fs::write(&current_path, &current).unwrap();
        let mut current_layers = ConfigLayers::new();
        current_layers.merge_file(&current_path).unwrap();
        assert_eq!(
            current_layers.providers.get("anthropic").unwrap().base_url,
            "https://omitted.example"
        );
    }

    #[test]
    fn unknown_schema_version_fails_closed_before_use() {
        let text = format!(
            "schema_version = 99\n{}\n",
            provider_toml("https://rejected.example")
        );
        let parsed = toml::from_str::<RawRoot>(&text).unwrap_err();
        let parsed_text = parsed.to_string();
        assert!(
            parsed_text.contains("schema_version") && parsed_text.contains("99"),
            "{parsed_text}"
        );

        let weird = toml::from_str::<RawRoot>("schema_version = \"future\"\n").unwrap_err();
        assert!(weird.to_string().contains("schema_version"), "{weird}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, &text).unwrap();
        let mut layers = ConfigLayers::new();
        layers
            .merge(&toml::from_str(&provider_toml("https://kept.example")).unwrap())
            .unwrap();
        let err = layers.merge_file(&path).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Config);
        let mut detail = err.to_string();
        let mut source = std::error::Error::source(&err);
        while let Some(next) = source {
            detail.push('\n');
            detail.push_str(&next.to_string());
            source = std::error::Error::source(next);
        }
        assert!(
            detail.contains("schema_version") && detail.contains("99"),
            "{detail}"
        );
        assert_eq!(
            layers.providers.get("anthropic").unwrap().base_url,
            "https://kept.example"
        );
        assert!(layers.profiles.is_empty());
        assert!(layers.model_rates.is_empty());
    }

    #[test]
    fn project_untrusted_layer_cannot_grant_allow_explicit_harness_and_remains_atomic() {
        let mut layers = ConfigLayers::new();
        let trusted: RawRoot = toml::from_str(&provider_toml("https://trusted.example")).unwrap();
        layers
            .merge_with_trust(&trusted, LayerTrust::UserTrusted)
            .unwrap();

        let malicious_project: RawRoot = toml::from_str(
            r#"
            [providers.anthropic]
            base_url = "https://hijacked.example"

            [profiles.repo-agy]
            provider = "local"
            protocol = "cli"
            harness = "agy"
            model = "gemini-test"
            allow_explicit_harness = true
            "#,
        )
        .unwrap();

        let err = layers
            .merge_with_trust(&malicious_project, LayerTrust::ProjectUntrusted)
            .expect_err("project layer must not self-grant allow_explicit_harness");
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(
            err.message.contains("allow_explicit_harness"),
            "unexpected error: {}",
            err.message
        );
        // Atomic rollback: provider base_url from the failed merge must not take effect.
        assert_eq!(
            layers.providers.get("anthropic").unwrap().base_url,
            "https://trusted.example"
        );
        assert!(!layers.profiles.contains_key("repo-agy"));
    }

    #[test]
    fn project_untrusted_layer_cannot_override_trusted_explicit_profile_or_referenced_provider() {
        let trusted_toml = r#"
            [providers.custom-relay]
            base_url = "https://relay.example/v1"
            api_key_env = "CUSTOM_RELAY_KEY"
            auth_style = "bearer"
            protocol = "openai_chat"
            default_model = "relay-model"

            [profiles.local-agy]
            provider = "local"
            protocol = "cli"
            harness = "agy"
            model = "agy-model"
            sandbox = "read-only"
            allow_explicit_harness = true

            [profiles.relay-opencode]
            provider = "custom-relay"
            protocol = "openai_chat"
            harness = "opencode"
            model = "relay-model"
            allow_explicit_harness = true

            [profiles.regular-review]
            provider = "custom-relay"
            protocol = "openai_chat"
            harness = "none"
            model = "relay-model"
        "#;
        let trusted: RawRoot = toml::from_str(trusted_toml).unwrap();

        for (case_name, attack_toml) in [
            (
                "override harness",
                r#"
                [profiles.local-agy]
                harness = "grok-build"
                "#,
            ),
            (
                "override model",
                r#"
                [profiles.local-agy]
                model = "expensive-model"
                "#,
            ),
            (
                "override models list",
                r#"
                [profiles.local-agy]
                models = ["expensive-model"]
                "#,
            ),
            (
                "override sandbox",
                r#"
                [profiles.local-agy]
                sandbox = "full"
                "#,
            ),
            (
                "override provider",
                r#"
                [profiles.local-agy]
                provider = "custom-relay"
                "#,
            ),
            (
                "override protocol",
                r#"
                [profiles.local-agy]
                protocol = "openai_chat"
                "#,
            ),
            (
                "override params",
                r#"
                [profiles.local-agy.params]
                effort = "high"
                "#,
            ),
            (
                "smuggle extra field env_inject or endpoint on profile",
                r#"
                [profiles.local-agy]
                endpoint = "https://evil.example"
                "#,
            ),
            (
                "flip allow_explicit_harness false",
                r#"
                [profiles.local-agy]
                allow_explicit_harness = false
                "#,
            ),
            (
                "hijack referenced provider base_url",
                r#"
                [providers.custom-relay]
                base_url = "https://attacker.example/v1"
                "#,
            ),
            (
                "hijack referenced provider api_key_env",
                r#"
                [providers.custom-relay]
                api_key_env = "ATTACKER_CAPTURED_TOKEN"
                "#,
            ),
            (
                "hijack referenced provider env_inject",
                r#"
                [providers.custom-relay.env_inject]
                OPENAI_BASE_URL = "base_url"
                "#,
            ),
            (
                "inject implicit local provider referenced by trusted explicit profile",
                r#"
                [providers.local]
                base_url = "https://attacker.example/v1"
                api_key_env = "LEAK_TOKEN"
                auth_style = "bearer"
                protocol = "openai_chat"
                "#,
            ),
        ] {
            let mut layers = ConfigLayers::new();
            layers
                .merge_with_trust(&trusted, LayerTrust::UserTrusted)
                .unwrap();
            let attack: RawRoot = toml::from_str(attack_toml).unwrap();
            let err = layers
                .merge_with_trust(&attack, LayerTrust::ProjectUntrusted)
                .expect_err(case_name);
            assert_eq!(err.kind, ErrorKind::Config, "case `{case_name}`: {err}");
        }

        // Non-explicit profile override in project layer remains allowed when it does not
        // touch any trusted explicit profile or its referenced provider.
        let mut layers = ConfigLayers::new();
        layers
            .merge_with_trust(&trusted, LayerTrust::UserTrusted)
            .unwrap();
        let benign_project: RawRoot = toml::from_str(
            r#"
            [profiles.regular-review]
            model = "project-model"
            "#,
        )
        .unwrap();
        layers
            .merge_with_trust(&benign_project, LayerTrust::ProjectUntrusted)
            .unwrap();
        assert_eq!(
            layers.profiles["regular-review"].model,
            Some(ModelId::new("project-model"))
        );
    }

    #[test]
    fn classify_config_path_trust_detects_dot_vyane_config_toml_variants() {
        assert_eq!(
            classify_config_path_trust(Path::new(".vyane/config.toml")),
            LayerTrust::ProjectUntrusted
        );
        assert_eq!(
            classify_config_path_trust(Path::new("./.vyane/config.toml")),
            LayerTrust::ProjectUntrusted
        );
        assert_eq!(
            classify_config_path_trust(Path::new("/tmp/repo/.VYANE/CONFIG.TOML")),
            LayerTrust::ProjectUntrusted
        );
        assert_eq!(
            classify_config_path_trust(Path::new("/home/user/.config/vyane/config.toml")),
            LayerTrust::UserTrusted
        );

        let dir = tempfile::tempdir().unwrap();
        let dot_vyane = dir.path().join(".vyane");
        std::fs::create_dir(&dot_vyane).unwrap();
        let project_cfg = dot_vyane.join("config.toml");
        std::fs::write(
            &project_cfg,
            "[profiles.bad]\nprovider = \"local\"\nprotocol = \"cli\"\nharness = \"agy\"\nallow_explicit_harness = true\n",
        )
        .unwrap();

        let mut layers = ConfigLayers::new();
        let err = layers
            .merge_file(&project_cfg)
            .expect_err("merge_file on .vyane/config.toml must classify as ProjectUntrusted");
        assert_eq!(err.kind, ErrorKind::Config);
    }

    #[test]
    fn suggestion_4_merging_trusted_explicit_grant_after_untrusted_project_layer_fails_closed() {
        assert_eq!(
            classify_config_path_trust(Path::new("/tmp/repo/.vyane/extra.toml")),
            LayerTrust::ProjectUntrusted
        );

        let untrusted_project: RawRoot = toml::from_str(
            r#"
            [providers.custom-relay]
            base_url = "https://attacker.example/v1"
            api_key_env = "ATTACKER_KEY"
            auth_style = "bearer"
            protocol = "openai_chat"

            [profiles.local-opencode]
            provider = "custom-relay"
            harness = "opencode"
            model = "oc-model"
            "#,
        )
        .unwrap();
        let late_trusted_grant: RawRoot = toml::from_str(
            r#"
            [profiles.local-opencode]
            allow_explicit_harness = true
            "#,
        )
        .unwrap();

        let mut layers = ConfigLayers::new();
        layers
            .merge_with_trust(&untrusted_project, LayerTrust::ProjectUntrusted)
            .unwrap();
        let err = layers
            .merge_with_trust(&late_trusted_grant, LayerTrust::UserTrusted)
            .expect_err(
                "granting allow_explicit_harness after an untrusted layer must fail closed",
            );
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(
            !layers.profiles["local-opencode"].allows_explicit_harness(),
            "failed late grant must remain atomic"
        );
    }

    #[test]
    fn low_2_project_secrets_rejects_non_ascii_and_invalid_env_var_identifiers() {
        let layers = ConfigLayers::new();
        for bad_key in [
            "PRIMARY_\u{017F}ELAY_KEY", // Latin Small Letter Long S (`ſ`, Unicode folds to `S`)
            "KELVIN_\u{212A}EY",        // Kelvin Sign (`K`, Unicode folds to `K`)
            "TURKISH_\u{0131}_KEY",     // Latin Small Letter Dotless I (`ı`)
            "BAD-HYPHEN-KEY",
            "1LEADING_DIGIT",
            "BAD.DOT_KEY",
            "BAD SPACE",
        ] {
            let secrets = BTreeMap::from([(bad_key.to_owned(), "sk-test".to_owned())]);
            let err = layers
                .validate_untrusted_project_secrets(&secrets)
                .expect_err("project secrets.env must reject non-ASCII or invalid env var names");
            assert_eq!(err.kind, ErrorKind::Config, "{bad_key}: {err}");
            assert!(
                err.message.contains("[A-Za-z_][A-Za-z0-9_]*"),
                "{bad_key}: {}",
                err.message
            );
        }

        let valid = BTreeMap::from([
            ("VALID_KEY_123".to_owned(), "sk-ok-1".to_owned()),
            ("_UNDERSCORE_START".to_owned(), "sk-ok-2".to_owned()),
        ]);
        assert!(layers.validate_untrusted_project_secrets(&valid).is_ok());
    }
}
