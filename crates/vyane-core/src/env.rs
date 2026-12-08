//! Child-process environment policy.
//!
//! Spawning a CLI harness with the parent's full environment is a real-world
//! footgun: credentials and base-URL overrides from the *calling* agent
//! session leak into the child and silently redirect or break its
//! authentication (e.g. a child meant to use provider A's key inherits
//! provider B's `*_API_KEY` / `*_BASE_URL` overrides and starts failing with
//! 401s — or worse, quietly bills the wrong account).
//!
//! Vyane therefore spawns harnesses **scrubbed by default**: a minimal
//! baseline of the parent environment, plus an explicit per-target injection
//! set derived from configuration. On Windows that baseline also keeps the
//! process and profile variables in [`WINDOWS_BASELINE_ENV`], and names are
//! matched ASCII-case-insensitively. POSIX matching stays case-sensitive.
//! A run's environment is self-contained and reproducible; inheriting the
//! full parent environment is an opt-in.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VyaneError};
use crate::target::Secret;

/// Parent variables that survive scrubbing on every platform. Everything a
/// well-behaved CLI needs to start, nothing that redirects model traffic.
///
/// POSIX matching is case-sensitive. Windows matching is ASCII-case-insensitive
/// and emits these spellings, so a parent `Path` becomes `PATH`.
pub const BASELINE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
];

/// Extra parent variables that survive scrubbing when the child platform is
/// Windows. These are the system, shell, temp, and profile paths a Windows
/// process expects. They are not part of the POSIX baseline.
///
/// Windows matching is ASCII-case-insensitive and emits these spellings, so
/// a parent `systemroot` becomes `SystemRoot`. POSIX scrubbing ignores this
/// list.
pub const WINDOWS_BASELINE_ENV: &[&str] = &[
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemDrive",
    "ProgramData",
    "HOMEDRIVE",
    "HOMEPATH",
];

/// Drop every entry whose name matches `key` ASCII-case-insensitively.
///
/// Unrelated names, including non-ASCII names that are not an ASCII case
/// variant of `key`, stay in the map. An empty map is left empty.
pub fn remove_env_key_case_insensitive(env: &mut BTreeMap<String, String>, key: &str) {
    env.retain(|existing, _| !existing.eq_ignore_ascii_case(key));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InheritMode {
    /// Start from [`BASELINE_ENV`] only (default). On Windows, also start from
    /// [`WINDOWS_BASELINE_ENV`]. Windows matches names ASCII-case-insensitively
    /// and emits the baseline spelling; POSIX matches names case-sensitively.
    #[default]
    Scrub,
    /// Inherit the full parent environment. Opt-in; injected values still win.
    /// On Windows, a later parent entry replaces any earlier entry whose name
    /// differs only by ASCII case. POSIX keeps distinct cases as distinct names.
    Full,
}

impl InheritMode {
    /// Stable snake_case token matching the serde rename for this inherit mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scrub => "scrub",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for InheritMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Policy for building a child process environment.
///
/// Injected values can carry credentials (an endpoint API key), so they are
/// held as [`Secret`]s: `Debug` lists only the injected variable names, and
/// serialization skips the injection set entirely. Only [`EnvPolicy::build`]
/// and [`EnvPolicy::build_for_platform`] expose the values, when the concrete
/// child environment is assembled.
///
/// The stored policy is platform-neutral. [`EnvPolicy::build`] applies the
/// host (`cfg!(windows)`). [`EnvPolicy::build_for_platform`] applies POSIX
/// rules when `windows` is false and Windows rules when `windows` is true.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct EnvPolicy {
    #[serde(default)]
    pub mode: InheritMode,
    /// Extra parent variables to allow through when scrubbing.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Variables injected for this run (auth, base URL, model overrides).
    /// Injection always wins over inherited values. Never serialized.
    #[serde(skip)]
    pub inject: BTreeMap<String, Secret>,
}

impl fmt::Debug for EnvPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvPolicy")
            .field("mode", &self.mode)
            .field("allow", &self.allow)
            .field("inject", &self.inject.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl EnvPolicy {
    /// The default policy: scrubbed baseline, nothing extra.
    pub fn scrubbed() -> Self {
        Self::default()
    }

    /// Add an injected variable. The value is held as a [`Secret`].
    pub fn inject(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.inject.insert(key.into(), Secret::new(value));
        self
    }

    /// Validate that this policy can be materialized without ambiguous key
    /// collisions on the target platform.
    ///
    /// On Windows (`windows == true`), injected environment variable names are
    /// matched ASCII-case-insensitively by the OS; two distinct keys in
    /// [`Self::inject`] that differ only by ASCII case fail closed with
    /// [`crate::ErrorKind::Config`] instead of silently overwriting in ASCII
    /// key order. Secret values are never included in the error message.
    pub fn validate_for_platform(&self, windows: bool) -> Result<()> {
        if !windows {
            return Ok(());
        }
        let mut seen: BTreeMap<String, &str> = BTreeMap::new();
        for key in self.inject.keys() {
            let folded = key.to_ascii_lowercase();
            if let Some(previous) = seen.insert(folded, key.as_str()) {
                return Err(VyaneError::config(format!(
                    "conflicting injected environment variable names differing only by ASCII case on Windows: `{previous}` and `{key}`"
                )));
            }
        }
        Ok(())
    }

    /// Build the concrete child environment from a snapshot of the parent's.
    ///
    /// Same as [`Self::build_for_platform`] with `windows` set to
    /// `cfg!(windows)`. Pure function of `(policy, parent)` on a given host:
    /// the same inputs always produce the same child environment.
    pub fn build(
        &self,
        parent: impl IntoIterator<Item = (String, String)>,
    ) -> Result<BTreeMap<String, String>> {
        self.build_for_platform(parent, cfg!(windows))
    }

    /// Build the concrete child environment for an explicit platform.
    ///
    /// `windows == false` is the POSIX policy: case-sensitive [`BASELINE_ENV`]
    /// and `allow` lookups, case-sensitive full inheritance, and case-sensitive
    /// injection. [`WINDOWS_BASELINE_ENV`] is not inherited.
    ///
    /// `windows == true` folds names ASCII-case-insensitively and keeps the
    /// last parent value for each folded name. Scrubbing emits [`BASELINE_ENV`]
    /// and [`WINDOWS_BASELINE_ENV`] in the spellings from those lists. An
    /// `allow` entry that is a case variant of a baseline name does not add
    /// another key; any other allowed name is inserted with the allow-list
    /// spelling, and a later allow entry replaces an earlier case variant.
    /// Injection fails closed with [`crate::ErrorKind::Config`] if two distinct
    /// injected keys collide under ASCII case folding; otherwise injection
    /// removes every inherited ASCII case variant of its name before inserting,
    /// so the injected spelling wins.
    ///
    /// Pure function of `(policy, parent, windows)`.
    pub fn build_for_platform(
        &self,
        parent: impl IntoIterator<Item = (String, String)>,
        windows: bool,
    ) -> Result<BTreeMap<String, String>> {
        self.validate_for_platform(windows)?;
        let mut out = BTreeMap::new();
        if windows {
            self.inherit_windows(&mut out, parent);
        } else {
            self.inherit_posix(&mut out, parent);
        }
        for (key, value) in &self.inject {
            if windows {
                remove_env_key_case_insensitive(&mut out, key);
            }
            out.insert(key.clone(), value.expose().to_string());
        }
        Ok(out)
    }

    /// POSIX rules. Case-sensitive, and identical to the historical `build`.
    fn inherit_posix(
        &self,
        out: &mut BTreeMap<String, String>,
        parent: impl IntoIterator<Item = (String, String)>,
    ) {
        match self.mode {
            InheritMode::Full => {
                out.extend(parent);
            }
            InheritMode::Scrub => {
                let parent: BTreeMap<String, String> = parent.into_iter().collect();
                for key in BASELINE_ENV {
                    if let Some(v) = parent.get(*key) {
                        out.insert((*key).to_string(), v.clone());
                    }
                }
                for key in &self.allow {
                    if let Some(v) = parent.get(key) {
                        out.insert(key.clone(), v.clone());
                    }
                }
            }
        }
    }

    /// Windows rules. The last parent entry for an ASCII-case-insensitive name wins.
    fn inherit_windows(
        &self,
        out: &mut BTreeMap<String, String>,
        parent: impl IntoIterator<Item = (String, String)>,
    ) {
        match self.mode {
            InheritMode::Full => {
                for (key, value) in parent {
                    remove_env_key_case_insensitive(out, &key);
                    out.insert(key, value);
                }
            }
            InheritMode::Scrub => {
                let parent = values_by_ascii_lower(parent);
                for key in BASELINE_ENV.iter().chain(WINDOWS_BASELINE_ENV.iter()) {
                    let folded = key.to_ascii_lowercase();
                    if let Some(value) = parent.get(&folded) {
                        out.insert((*key).to_string(), value.clone());
                    }
                }
                for allow_key in &self.allow {
                    let folded = allow_key.to_ascii_lowercase();
                    let Some(value) = parent.get(&folded) else {
                        continue;
                    };
                    if is_baseline_name(allow_key) {
                        continue;
                    }
                    remove_env_key_case_insensitive(out, allow_key);
                    out.insert(allow_key.clone(), value.clone());
                }
            }
        }
    }
}

/// Last parent value for each ASCII-lowercased name, in input order.
fn values_by_ascii_lower(
    parent: impl IntoIterator<Item = (String, String)>,
) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for (key, value) in parent {
        values.insert(key.to_ascii_lowercase(), value);
    }
    values
}

fn is_baseline_name(key: &str) -> bool {
    BASELINE_ENV
        .iter()
        .chain(WINDOWS_BASELINE_ENV.iter())
        .any(|candidate| candidate.eq_ignore_ascii_case(key))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::ErrorKind;

    fn parent() -> Vec<(String, String)> {
        [
            ("PATH", "/usr/bin"),
            ("HOME", "/home/u"),
            ("SOME_API_KEY", "parent-secret"),
            ("SOME_BASE_URL", "https://parent.example"),
            ("EDITOR", "vim"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn scrub_drops_credential_lookalikes() {
        let env = EnvPolicy::scrubbed().build(parent()).unwrap();
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert!(!env.contains_key("SOME_API_KEY"));
        assert!(!env.contains_key("SOME_BASE_URL"));
        assert!(!env.contains_key("EDITOR"));
    }

    #[test]
    fn allowlist_lets_named_vars_through() {
        let mut policy = EnvPolicy::scrubbed();
        policy.allow.push("EDITOR".to_string());
        let env = policy.build(parent()).unwrap();
        assert_eq!(env.get("EDITOR").map(String::as_str), Some("vim"));
        assert!(!env.contains_key("SOME_API_KEY"));
    }

    #[test]
    fn injection_wins_over_parent_even_in_full_mode() {
        let mut policy = EnvPolicy {
            mode: InheritMode::Full,
            ..Default::default()
        };
        policy
            .inject
            .insert("SOME_API_KEY".into(), Secret::new("child-secret"));
        let env = policy.build(parent()).unwrap();
        assert_eq!(
            env.get("SOME_API_KEY").map(String::as_str),
            Some("child-secret")
        );
        assert_eq!(env.get("EDITOR").map(String::as_str), Some("vim"));
    }

    #[test]
    fn build_is_deterministic() {
        let policy = EnvPolicy::scrubbed().inject("A", "1");
        assert_eq!(
            policy.build(parent()).unwrap(),
            policy.build(parent()).unwrap()
        );
    }

    #[test]
    fn inherit_mode_tokens_match_serde_snake_case() {
        assert_eq!(InheritMode::Scrub.as_str(), "scrub");
        assert_eq!(InheritMode::Full.to_string(), "full");
    }

    /// Injected values can be an endpoint API key, and `EnvPolicy` travels
    /// inside `HarnessJob`, so neither a `{job:?}` log line nor a serialized
    /// snapshot may carry an injected value. `Debug` keeps the variable names.
    #[test]
    fn injected_values_are_redacted_in_debug_and_never_serialized() {
        const CANARY: &str = "sk-CANARY-NOT-A-REAL-KEY";
        let policy = EnvPolicy::scrubbed().inject("ANTHROPIC_API_KEY", CANARY);
        let debug = format!("{policy:?}");
        let json = serde_json::to_string(&policy).unwrap_or_default();
        assert!(!debug.contains(CANARY), "Debug leaks the key: {debug}");
        assert!(debug.contains("ANTHROPIC_API_KEY"), "{debug}");
        assert!(!json.contains(CANARY), "Serialize leaks the key: {json}");
        assert!(!json.contains("inject"), "{json}");
        assert_eq!(
            policy
                .build(parent())
                .unwrap()
                .get("ANTHROPIC_API_KEY")
                .map(String::as_str),
            Some(CANARY)
        );
        for windows in [false, true] {
            let built = policy.build_for_platform(parent(), windows).unwrap();
            assert_eq!(
                built.get("ANTHROPIC_API_KEY").map(String::as_str),
                Some(CANARY)
            );
            let again = format!("{policy:?}");
            let again_json = serde_json::to_string(&policy).unwrap_or_default();
            assert!(!again.contains(CANARY));
            assert!(!again_json.contains(CANARY));
            assert!(!again_json.contains("inject"));
        }
    }

    #[test]
    fn build_delegates_to_the_host_platform() {
        let policy = EnvPolicy::scrubbed().inject("A", "1");
        assert_eq!(
            policy.build(parent()).unwrap(),
            policy.build_for_platform(parent(), cfg!(windows)).unwrap()
        );
    }

    #[test]
    fn windows_build_fails_closed_on_case_colliding_injected_keys() {
        const REAL_SECRET: &str = "sk-REAL-CANARY-VALUE";
        const SHADOW_SECRET: &str = "sk-SHADOW-CANARY-VALUE";
        let policy = EnvPolicy::scrubbed()
            .inject("API_KEY", REAL_SECRET)
            .inject("api_key", SHADOW_SECRET);

        let err = policy
            .build_for_platform(parent(), true)
            .expect_err("Windows build must fail closed on case-colliding inject keys");
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(err.message.contains("API_KEY"), "{}", err.message);
        assert!(err.message.contains("api_key"), "{}", err.message);
        assert!(
            !err.message.contains(REAL_SECRET),
            "error leaked secret: {}",
            err.message
        );
        assert!(
            !err.message.contains(SHADOW_SECRET),
            "error leaked secret: {}",
            err.message
        );

        // POSIX remains case-sensitive and keeps both keys distinct.
        let posix = policy.build_for_platform(parent(), false).unwrap();
        assert_eq!(posix.get("API_KEY").map(String::as_str), Some(REAL_SECRET));
        assert_eq!(
            posix.get("api_key").map(String::as_str),
            Some(SHADOW_SECRET)
        );
    }

    fn flip_ascii_case_at_least_one(key: &str, mask: u64) -> String {
        let mut flipped = false;
        let mut out = String::with_capacity(key.len());
        for (idx, ch) in key.chars().enumerate() {
            if ch.is_ascii_alphabetic() && ((mask >> (idx % 64)) & 1 == 1) {
                flipped = true;
                out.push(if ch.is_ascii_lowercase() {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                });
            } else {
                out.push(ch);
            }
        }
        if !flipped {
            out.clear();
            let mut toggled = false;
            for ch in key.chars() {
                if !toggled && ch.is_ascii_alphabetic() {
                    toggled = true;
                    out.push(if ch.is_ascii_lowercase() {
                        ch.to_ascii_uppercase()
                    } else {
                        ch.to_ascii_lowercase()
                    });
                } else {
                    out.push(ch);
                }
            }
        }
        out
    }

    proptest! {
        #[test]
        fn prop_windows_build_rejects_any_ascii_case_colliding_inject_pair(
            base in "[A-Za-z][A-Za-z0-9_]{0,15}",
            mask in any::<u64>(),
            full_mode in any::<bool>(),
            val_a in "[a-zA-Z0-9_-]{4,16}",
            val_b in "[a-zA-Z0-9_-]{4,16}",
        ) {
            let variant = flip_ascii_case_at_least_one(&base, mask);
            prop_assume!(variant != base);
            let secret_a = format!("CANARY_A_{val_a}");
            let secret_b = format!("CANARY_B_{val_b}");
            let policy = EnvPolicy {
                mode: if full_mode { InheritMode::Full } else { InheritMode::Scrub },
                ..EnvPolicy::scrubbed()
            }
            .inject(base.clone(), secret_a.clone())
            .inject(variant.clone(), secret_b.clone());

            let err = policy.build_for_platform(parent(), true).unwrap_err();
            prop_assert_eq!(err.kind, ErrorKind::Config);
            prop_assert!(!err.message.contains(&secret_a));
            prop_assert!(!err.message.contains(&secret_b));

            let posix = policy.build_for_platform(parent(), false).unwrap();
            prop_assert_eq!(posix.get(&base).map(String::as_str), Some(secret_a.as_str()));
            prop_assert_eq!(posix.get(&variant).map(String::as_str), Some(secret_b.as_str()));
        }

        #[test]
        fn prop_windows_build_keeps_all_distinct_folded_inject_keys_unique(
            entries in prop::collection::vec(("[A-Za-z][A-Za-z0-9_]{0,10}", "[a-z0-9]{1,8}"), 0..8),
            parent_entries in prop::collection::vec(("[A-Za-z][A-Za-z0-9_]{0,10}", "[a-z0-9]{1,8}"), 0..10),
            full_mode in any::<bool>(),
        ) {
            let mut deduped: BTreeMap<String, (String, String)> = BTreeMap::new();
            for (k, v) in entries {
                deduped.entry(k.to_ascii_lowercase()).or_insert((k, v));
            }
            let mut policy = EnvPolicy {
                mode: if full_mode { InheritMode::Full } else { InheritMode::Scrub },
                ..EnvPolicy::scrubbed()
            };
            for (k, v) in deduped.values() {
                policy = policy.inject(k.clone(), v.clone());
            }

            let built = policy.build_for_platform(parent_entries, true).unwrap();
            for (k, v) in deduped.values() {
                prop_assert_eq!(built.get(k).map(String::as_str), Some(v.as_str()));
            }
            // No two keys in the materialized Windows env may collide under ASCII case folding.
            let mut folded_keys = std::collections::BTreeSet::new();
            for key in built.keys() {
                prop_assert!(
                    folded_keys.insert(key.to_ascii_lowercase()),
                    "duplicate folded key in Windows env: {:?}",
                    built
                );
            }
        }
    }
}
