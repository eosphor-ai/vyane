//! User-configured target preferences for tags, stages, and tiers.

use serde::{Deserialize, Serialize};

use crate::decision::{RouteEffort, RouteTier};

/// A user-configured preference for a tag, stage, or tier. When the router
/// matches a tag/stage/tier, it uses this preference's provider/model/effort
/// instead of the default fallback.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteTargetPreference {
    /// Opaque caller-owned identity for this preference. The router never
    /// interprets it; it only copies it into the resulting `RouteDecision` so
    /// adapters can recover an exact target/profile without reverse-mapping a
    /// potentially non-unique provider/model pair.
    #[serde(default)]
    pub selection_key: String,
    pub provider: String,
    #[serde(default)]
    pub model: String,
    /// `"low"`, `"medium"`, `"high"`, `"xhigh"`, `"max"`. Empty = inherit from tier.
    #[serde(default)]
    pub effort: String,
    #[serde(default)]
    pub tier: String,
}

/// The full preference table. Resolution precedence: **stage → tag → tier →
/// default**. The first match wins.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutePreferenceTable {
    #[serde(default)]
    pub tag_preferences: std::collections::BTreeMap<String, RouteTargetPreference>,
    #[serde(default)]
    pub stage_preferences: std::collections::BTreeMap<String, RouteTargetPreference>,
    #[serde(default)]
    pub tier_preferences: std::collections::BTreeMap<String, RouteTargetPreference>,
    #[serde(default)]
    pub default: Option<RouteTargetPreference>,
}

impl RoutePreferenceTable {
    /// Resolve a preference for the given stage, tags, and tier, in precedence
    /// order (stage → tag → tier → default). Returns `None` when nothing
    /// matches and no default is configured.
    pub fn resolve(
        &self,
        stage: &str,
        tags: &[String],
        tier: RouteTier,
    ) -> Option<&RouteTargetPreference> {
        self.matching(stage, tags, tier)
            .next()
            .map(|(preference, _)| preference)
    }

    /// Match preferences in precedence order. Carry the original tag only
    /// for a tag preference, so the selected candidate can be attributed
    /// without repeating the lookup.
    pub(crate) fn matching<'table, 'task>(
        &'table self,
        stage: &str,
        tags: &'task [String],
        tier: RouteTier,
    ) -> impl Iterator<Item = (&'table RouteTargetPreference, Option<&'task str>)> {
        let stage_key = normalize_key(stage);
        let stage_preference = (!stage_key.is_empty())
            .then(|| self.stage_preferences.get(&stage_key))
            .flatten();
        let tier_preference = self.tier_preferences.get(tier.as_str());

        stage_preference
            .into_iter()
            .map(|preference| (preference, None))
            .chain(tags.iter().filter_map(move |tag| {
                self.tag_preferences
                    .get(&normalize_key(tag))
                    .map(|preference| (preference, Some(tag.as_str())))
            }))
            .chain(
                tier_preference
                    .into_iter()
                    .map(|preference| (preference, None)),
            )
            .chain(self.default.iter().map(|preference| (preference, None)))
    }
}

/// Normalize a key for lookup and insertion: lowercase, collapse non-alphanumeric
/// to hyphens, trim. Mirrors the Python `_normalize_route_key`.
///
/// Must be called on BOTH insertion (when building the table from config) and
/// lookup (when resolving) so mixed-case tags like `"Front-End"` match.
pub fn normalize_key(value: &str) -> String {
    value
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Parse an effort string into a [`RouteEffort`]. Falls back to `Medium`.
pub fn parse_effort(s: &str) -> RouteEffort {
    match s.trim().to_ascii_lowercase().as_str() {
        "low" => RouteEffort::Low,
        "high" => RouteEffort::High,
        "xhigh" => RouteEffort::Xhigh,
        "max" => RouteEffort::Max,
        _ => RouteEffort::Medium,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::decision::RouteTier;
    use std::collections::BTreeMap;

    fn pref(provider: &str) -> RouteTargetPreference {
        RouteTargetPreference {
            selection_key: String::new(),
            provider: provider.into(),
            model: String::new(),
            effort: String::new(),
            tier: String::new(),
        }
    }

    #[test]
    fn stage_wins_over_tag() {
        let mut stage_prefs = BTreeMap::new();
        stage_prefs.insert("review".into(), pref("reviewer"));
        let mut tag_prefs = BTreeMap::new();
        tag_prefs.insert("code".into(), pref("coder"));
        let table = RoutePreferenceTable {
            tag_preferences: tag_prefs,
            stage_preferences: stage_prefs,
            ..Default::default()
        };
        let resolved = table.resolve("review", &["code".into()], RouteTier::Mainline);
        assert_eq!(resolved.unwrap().provider, "reviewer");
    }

    #[test]
    fn tag_wins_over_tier() {
        let mut tag_prefs = BTreeMap::new();
        tag_prefs.insert("frontend".into(), pref("frontend-provider"));
        let mut tier_prefs = BTreeMap::new();
        tier_prefs.insert("mainline".into(), pref("mainline-provider"));
        let table = RoutePreferenceTable {
            tag_preferences: tag_prefs,
            tier_preferences: tier_prefs,
            ..Default::default()
        };
        let resolved = table.resolve("", &["frontend".into()], RouteTier::Mainline);
        assert_eq!(resolved.unwrap().provider, "frontend-provider");
    }

    #[test]
    fn default_fallback() {
        let table = RoutePreferenceTable {
            default: Some(pref("fallback")),
            ..Default::default()
        };
        let resolved = table.resolve("", &[], RouteTier::Mainline);
        assert_eq!(resolved.unwrap().provider, "fallback");
    }

    #[test]
    fn no_match_returns_none() {
        let table = RoutePreferenceTable::default();
        let resolved = table.resolve("", &[], RouteTier::Mainline);
        assert!(resolved.is_none());
    }

    #[test]
    fn key_normalization() {
        assert_eq!(normalize_key("  Front-End  "), "front-end");
        assert_eq!(normalize_key("Code Gen!"), "code-gen");
    }
}
