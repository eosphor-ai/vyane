//! Local, operator-owned admission for one explicit dispatch. The process
//! selects the policy. A request may describe work but cannot grant a route.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use vyane_core::{APPLIED_EFFORT_LABEL, AdapterTransport, Effort, RunRecord, TaskSpec, VyaneError};

use crate::{
    DispatchCallerOrigin, DispatchPlan, LoadedConfig, RequestTargetOverrides,
    plan_dispatch_with_overrides_and_origin, validate_agy_model_syntax,
};

pub const ROUTING_DENIED: &str = "managed routing denied";

fn denied() -> VyaneError {
    VyaneError::config(ROUTING_DENIED)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub enum TaskClass {
    #[default]
    General,
    Light,
}

impl TryFrom<String> for TaskClass {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        value.parse()
    }
}

impl std::str::FromStr for TaskClass {
    type Err = &'static str;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "general" => Ok(Self::General),
            "light" => Ok(Self::Light),
            _ => Err(ROUTING_DENIED),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    rules: Vec<Rule>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rule {
    harness: String,
    model: String,
    effort: Effort,
    task_class: TaskClass,
}

fn suffix(model: &str) -> Option<(&str, Effort)> {
    let (family, token) = model.rsplit_once('-')?;
    Some((family, token.parse().ok()?))
}

fn canonical(model: &str, explicit: Option<Effort>) -> Option<(String, Effort)> {
    let (family, effort) = match suffix(model) {
        Some((family, level)) if explicit.is_none_or(|e| e == level) => (family, level),
        Some(_) => return None,
        None => (model, explicit?),
    };
    if family.is_empty() || family.ends_with('-') || suffix(family).is_some() {
        return None;
    }
    let id = format!("{family}-{effort}");
    validate_agy_model_syntax(&id).ok()?;
    Some((id, effort))
}

fn permitted(path: &Path, request: &Rule) -> Option<()> {
    const LIMIT: u64 = 1024 * 1024;
    if !path.is_absolute() || !path.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > LIMIT {
        return None;
    }
    let policy: Policy = serde_json::from_slice(&bytes).ok()?;
    if policy.version != 1
        || !policy.rules.iter().all(|r| {
            r.harness == "agy"
                && canonical(&r.model, None).is_some_and(|(_, level)| level == r.effort)
        })
    {
        return None;
    }
    policy.rules.contains(request).then_some(())
}

fn sensitive(value: &str) -> bool {
    value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|token| {
            ["review", "reviewer", "critical"]
                .iter()
                .any(|word| token.eq_ignore_ascii_case(word))
        })
}

fn restricted_label(key: &str, value: &str) -> bool {
    match key
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "role" | "stage" | "task_class" => sensitive(value),
        "critical" | "reviewer" => {
            !matches!(value.trim().to_ascii_lowercase().as_str(), "false" | "0")
        }
        _ => false,
    }
}

#[derive(Clone, Default)]
pub struct ManagedRouting {
    path: Option<PathBuf>,
    required: bool,
    class: Option<TaskClass>,
    sensitive: bool,
}

impl ManagedRouting {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            ..Self::default()
        }
    }

    /// Only use the operator's process environment. Project config and
    /// environment overlays used for provider lookup have no authority here.
    pub fn from_env() -> Self {
        std::env::var_os("VYANE_ROUTING_POLICY")
            .map_or_else(Self::default, |path| Self::new(path.into()))
    }

    pub fn require_path(mut self, path: Option<&Path>) -> Result<Self> {
        if let Some(path) = path {
            if !path.is_absolute() || self.path.as_deref() != Some(path) {
                return Err(denied().into());
            }
            self.required = true;
        }
        Ok(self)
    }

    pub fn for_request(mut self, class: Option<TaskClass>, labels: &[String]) -> Self {
        self.class = class;
        // Inspect every occurrence before the normal last-value-wins merge.
        self.sensitive = labels.iter().any(|label| {
            label
                .split_once('=')
                .is_some_and(|(key, value)| restricted_label(key, value))
        });
        self
    }

    /// Normalize before existing profile locks and remote model checks. Check
    /// the final bound target again, including aliases and harness overrides.
    #[allow(clippy::too_many_arguments)]
    pub fn plan(
        &self,
        loaded: &LoadedConfig,
        selector: &str,
        overrides: &RequestTargetOverrides,
        task: &mut TaskSpec,
        quota: Option<&Path>,
        effort: Option<Effort>,
        origin: DispatchCallerOrigin,
    ) -> Result<DispatchPlan> {
        let resolve =
            |selector: &str, overrides: &RequestTargetOverrides, task: &mut TaskSpec, effort| {
                plan_dispatch_with_overrides_and_origin(
                    loaded, selector, overrides, task, quota, effort, origin,
                )
            };
        if self.path.is_none() && self.class.is_none() && !self.required {
            return resolve(selector, overrides, task, effort);
        }
        let name = selector.strip_prefix("profile:").unwrap_or(selector);
        let profile = loaded.config.profiles.get(name);
        let inline = (!selector.starts_with("profile:"))
            .then(|| {
                selector
                    .strip_prefix("target:")
                    .unwrap_or(selector)
                    .split_once('/')
            })
            .flatten();
        let bound_agy = profile.is_some_and(|p| p.harness.as_deref() == Some("agy"))
            || inline.is_some_and(|(provider, _)| {
                crate::selector::provider_harness(&loaded.config, provider)
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("agy")
            });
        let requested_agy = overrides.harness.as_deref().map(str::trim) == Some("agy");
        if !self.required && !bound_agy && !requested_agy {
            let plan = resolve(selector, overrides, task, effort)?;
            if plan.chain.iter().any(|b| {
                b.target
                    .harness
                    .as_ref()
                    .is_some_and(|h| h.as_str() == "agy")
            }) {
                return Err(denied().into());
            }
            return Ok(plan);
        }
        let path = self.path.as_deref().ok_or_else(denied)?;
        let class = self.class.unwrap_or_default();
        if selector.eq_ignore_ascii_case("auto")
            || (class == TaskClass::Light
                && (self.sensitive
                    || task
                        .labels
                        .iter()
                        .any(|(key, value)| restricted_label(key, value))
                    || sensitive(name)
                    || profile.is_some_and(|p| p.stage.as_deref().is_some_and(sensitive))))
        {
            return Err(denied().into());
        }
        let raw = match (inline, overrides.model.as_deref()) {
            (Some((_, model)), None) | (None, Some(model)) => model,
            _ => return Err(denied().into()),
        };
        let (model, level) = canonical(raw, effort).ok_or_else(denied)?;
        let mut normalized = overrides.clone();
        let rewritten;
        let target = if inline.is_some() {
            rewritten = format!("{}{}", &selector[..selector.len() - raw.len()], model);
            rewritten.as_str()
        } else {
            normalized.model = Some(model.clone());
            selector
        };
        let plan = resolve(target, &normalized, task, Some(level)).map_err(|_| denied())?;
        let [bound] = plan.chain.as_slice() else {
            return Err(denied().into());
        };
        if bound.transport != AdapterTransport::CliWrap
            || bound
                .target
                .harness
                .as_ref()
                .is_none_or(|h| h.as_str() != "agy")
            || bound.target.model.as_str() != model
            || bound.params.effort != Some(level)
            || ["model", "effort", "reasoning_effort"]
                .iter()
                .any(|k| bound.params.extra.contains_key(*k))
        {
            return Err(denied().into());
        }
        permitted(
            path,
            &Rule {
                harness: "agy".into(),
                model,
                effort: level,
                task_class: class,
            },
        )
        .ok_or_else(denied)?;
        task.labels.insert("routing.managed".into(), "v1".into());
        task.labels
            .insert("routing.requested_model".into(), raw.into());
        Ok(plan)
    }
}

#[derive(Debug, Serialize)]
pub struct RoutingReceipt {
    requested_model: String,
    requested_effort: Effort,
    actual_model: Option<String>,
    actual_effort: Option<Effort>,
}

impl RoutingReceipt {
    pub fn from_record(record: &RunRecord) -> Option<Self> {
        record.labels.get("routing.managed")?;
        let actual_model = record.effective_model.clone();
        Some(Self {
            requested_model: record.labels.get("routing.requested_model")?.clone(),
            requested_effort: record.labels.get(APPLIED_EFFORT_LABEL)?.parse().ok()?,
            actual_effort: actual_model.as_deref().and_then(suffix).map(|(_, e)| e),
            actual_model,
        })
    }
}
