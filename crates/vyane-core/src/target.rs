//! The four-layer target model: provider / protocol / harness / model,
//! plus the resolved forms the kernel executes against.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::task::Effort;

/// Who supplies the endpoint, credentials, quota and billing.
///
/// Provider ids are configuration-defined, not a closed set: `"openai"`,
/// `"anthropic"`, `"my-relay"` are all valid. An OpenAI-compatible relay is a
/// provider in its own right — never conflate it with the protocol it speaks.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(pub String);

impl ProviderId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A concrete model id, only meaningful within one provider.
///
/// Failover must never carry a model id from one provider to another unless
/// the configuration explicitly declares them compatible.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelId(pub String);

impl ModelId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The wire format of a chat request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Protocol {
    OpenaiChat,
    OpenaiResponses,
    AnthropicMessages,
    /// Native Gemini `generateContent` / `streamGenerateContent` over HTTP and
    /// SSE. The API key travels only in the `x-goog-api-key` header.
    Gemini,
}

impl Protocol {
    /// Stable snake_case token matching the serde rename for this protocol.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiChat => "openai_chat",
            Self::OpenaiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::Gemini => "gemini",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CLI harnesses assembled only through explicit caller selection and never
/// admitted into automatic routing, failover, or broadcast default pools.
pub const EXPLICIT_ONLY_HARNESSES: &[&str] = &[
    "opencode",
    "cursor-cli",
    "grok-build",
    "kimi-code",
    "codebuddy",
    "agy",
];

/// Every concrete CLI harness adapter supported for explicit harness dispatch
/// (built-in pool, resident app-server, and explicit-only adapters).
pub const ALL_CLI_HARNESSES: &[&str] = &[
    "claude-code",
    "codex-cli",
    "codex-app-server",
    "cursor-cli",
    "grok-build",
    "kimi-code",
    "codebuddy",
    "opencode",
    "agy",
];

const ALL_SANDBOXES: &[Sandbox] = &[Sandbox::ReadOnly, Sandbox::Write, Sandbox::Full];
const CURSOR_SANDBOXES: &[Sandbox] = &[Sandbox::ReadOnly, Sandbox::Full];
const GROK_SANDBOXES: &[Sandbox] = &[Sandbox::Write, Sandbox::Full];
const READ_ONLY_SANDBOXES: &[Sandbox] = &[Sandbox::ReadOnly];

const LOW_TO_MAX_EFFORTS: &[Effort] = &[
    Effort::Low,
    Effort::Medium,
    Effort::High,
    Effort::Xhigh,
    Effort::Max,
];
const LOW_TO_XHIGH_EFFORTS: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High, Effort::Xhigh];
const LOW_TO_HIGH_EFFORTS: &[Effort] = &[Effort::Low, Effort::Medium, Effort::High];

/// How a CLI harness treats one structured [`Effort`] level.
///
/// Dispatch drops a profile-supplied level on a [`Self::NotMapped`] harness
/// with a warning and refuses [`Self::UnsupportedLevel`] before spawn. A
/// caller that takes an explicit per-request level can use
/// [`HarnessKind::effort_support`] to refuse either case up front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffortSupport {
    /// The adapter maps this level onto its CLI.
    Supported,
    /// The adapter maps no effort level at all.
    NotMapped,
    /// The adapter maps effort, but not this level.
    UnsupportedLevel,
}

/// Declarative runtime capabilities advertised by one CLI harness adapter.
///
/// Every flag reflects what the Rust adapter actually implements today, never
/// planned or upstream-only features. Front ends (such as `vyane acp`) derive
/// protocol capability advertisements and config options directly from this
/// matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarnessCapabilities {
    /// Whether the adapter implements incremental [`crate::Harness::run_stream`].
    pub streaming: bool,
    /// Whether the adapter forwards `HarnessJob::resume` and returns a native
    /// session id on completion.
    pub native_resume: bool,
    /// Sandbox tiers the adapter accepts without failing closed before spawn.
    pub supported_sandboxes: &'static [Sandbox],
    /// Whether the adapter forwards HTTP MCP servers into the underlying CLI.
    pub mcp_http: bool,
    /// Whether the adapter accepts structured image input blocks directly.
    pub image_input: bool,
    /// Effort levels the adapter maps from structured `GenParams::effort`
    /// onto a CLI flag or config override. Empty when the adapter does not
    /// map structured effort at all.
    pub supported_efforts: &'static [Effort],
}

impl HarnessCapabilities {
    /// Capability set for an unknown or unsupported harness.
    #[must_use]
    pub const fn unsupported() -> Self {
        Self {
            streaming: false,
            native_resume: false,
            supported_sandboxes: &[],
            mcp_http: false,
            image_input: false,
            supported_efforts: &[],
        }
    }

    /// Whether this harness accepts `sandbox` without refusing it before spawn.
    #[must_use]
    pub fn supports_sandbox(self, sandbox: Sandbox) -> bool {
        self.supported_sandboxes.contains(&sandbox)
    }

    /// Whether this harness maps `effort` onto its CLI.
    #[must_use]
    pub fn supports_effort(self, effort: Effort) -> bool {
        self.supported_efforts.contains(&effort)
    }

    /// How this harness treats one structured effort level.
    #[must_use]
    pub fn effort_support(self, effort: Effort) -> EffortSupport {
        if self.supports_effort(effort) {
            EffortSupport::Supported
        } else if self.supported_efforts.is_empty() {
            EffortSupport::NotMapped
        } else {
            EffortSupport::UnsupportedLevel
        }
    }

    /// Whether this harness maps any structured effort level onto its CLI.
    ///
    /// Derived from [`Self::supported_efforts`]; kept for boolean capability
    /// advertisements.
    #[must_use]
    pub fn reasoning_effort(self) -> bool {
        !self.supported_efforts.is_empty()
    }
}

/// The execution shell a run works inside.
///
/// A harness decides workspace capabilities: files, shell, tools, MCP,
/// long-lived sessions, sandboxing. Direct HTTP chat has *no* harness — that
/// is expressed as `Option<HarnessKind>::None` on [`Target`], never as a
/// pseudo-harness value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HarnessKind {
    ClaudeCode,
    CodexCli,
    OpenCode,
    Other(String),
}

impl HarnessKind {
    pub fn as_str(&self) -> &str {
        match self {
            HarnessKind::ClaudeCode => "claude-code",
            HarnessKind::CodexCli => "codex-cli",
            HarnessKind::OpenCode => "opencode",
            HarnessKind::Other(s) => s,
        }
    }

    /// Whether this harness belongs to the built-in default pool
    /// (`claude-code` or `codex-cli`).
    #[must_use]
    pub fn is_builtin_pool(&self) -> bool {
        matches!(self, Self::ClaudeCode | Self::CodexCli)
    }

    /// Whether this harness is assembled only through explicit selection
    /// (`opencode`, `cursor-cli`, `grok-build`, `kimi-code`, `codebuddy`, or
    /// `agy`; case-sensitive lowercase).
    #[must_use]
    pub fn is_explicit_only(&self) -> bool {
        match self {
            Self::OpenCode => true,
            Self::Other(name) => EXPLICIT_ONLY_HARNESSES.contains(&name.as_str()),
            Self::ClaudeCode | Self::CodexCli => false,
        }
    }

    /// Declarative capabilities for this harness adapter.
    #[must_use]
    pub fn capabilities(&self) -> HarnessCapabilities {
        match self.as_str() {
            // Claude Code `--effort` accepts low through max.
            "claude-code" => HarnessCapabilities {
                streaming: true,
                native_resume: true,
                supported_sandboxes: ALL_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: LOW_TO_MAX_EFFORTS,
            },
            // Codex `model_reasoning_effort` tops out at xhigh.
            "codex-cli" | "codex-app-server" => HarnessCapabilities {
                streaming: true,
                native_resume: true,
                supported_sandboxes: ALL_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: LOW_TO_XHIGH_EFFORTS,
            },
            "cursor-cli" => HarnessCapabilities {
                streaming: true,
                native_resume: true,
                supported_sandboxes: CURSOR_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: &[],
            },
            // Grok Build `--reasoning-effort` documents low through max as
            // canonical levels; the selected model may still accept fewer.
            "grok-build" => HarnessCapabilities {
                streaming: true,
                native_resume: true,
                supported_sandboxes: GROK_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: LOW_TO_MAX_EFFORTS,
            },
            "kimi-code" => HarnessCapabilities {
                streaming: true,
                native_resume: true,
                supported_sandboxes: ALL_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: &[],
            },
            "opencode" | "codebuddy" => HarnessCapabilities {
                streaming: false,
                native_resume: true,
                supported_sandboxes: ALL_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: &[],
            },
            // agy `--effort` accepts only low, medium, and high.
            "agy" => HarnessCapabilities {
                streaming: false,
                native_resume: true,
                supported_sandboxes: READ_ONLY_SANDBOXES,
                mcp_http: false,
                image_input: false,
                supported_efforts: LOW_TO_HIGH_EFFORTS,
            },
            _ => HarnessCapabilities::unsupported(),
        }
    }

    /// How this harness treats `effort`; see [`EffortSupport`].
    #[must_use]
    pub fn effort_support(&self, effort: Effort) -> EffortSupport {
        self.capabilities().effort_support(effort)
    }

    /// Error text for refusing `effort` on this harness before spawn.
    ///
    /// Names the harness, the requested level, the levels it maps, and the
    /// remedy.
    #[must_use]
    pub fn unsupported_effort_message(&self, effort: Effort) -> String {
        format!(
            "harness `{self}` does not support effort `{effort}` (supported levels: {}); \
             choose a supported level or remove `effort` from the profile params",
            self.supported_effort_levels()
        )
    }

    /// Error text for refusing an effort level that was chosen explicitly for
    /// one request (CLI `--effort`, MCP or REST `effort`) rather than taken
    /// from profile params.
    ///
    /// Names the harness, the requested level and the levels it maps, and
    /// tells the caller to change the request: there is no profile setting to
    /// remove.
    #[must_use]
    pub fn unsupported_request_effort_message(&self, effort: Effort) -> String {
        let remedy = if self.capabilities().supported_efforts.is_empty() {
            "send the request without an effort level"
        } else {
            "choose a supported level for this request"
        };
        format!(
            "harness `{self}` does not support effort `{effort}` (supported levels: {}); {remedy}",
            self.supported_effort_levels()
        )
    }

    fn supported_effort_levels(&self) -> String {
        let supported = self.capabilities().supported_efforts;
        if supported.is_empty() {
            "none; it maps no effort level".to_string()
        } else {
            supported
                .iter()
                .map(Effort::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        }
    }

    /// Warning text for dropping `effort` on a harness that maps no effort.
    #[must_use]
    pub fn ignored_effort_message(&self, effort: Effort) -> String {
        format!(
            "harness `{self}` maps no effort level; ignoring effort `{effort}` for this target \
             (remove `effort` from the profile params to silence this warning)"
        )
    }

    /// Whether the adapter for this harness passes a native session handle
    /// to its CLI.
    #[must_use]
    pub fn supports_native_resume(&self) -> bool {
        self.capabilities().native_resume
    }

    /// Whether this harness is a supported CLI harness (built-in pool or
    /// explicit-only).
    #[must_use]
    pub fn is_supported_cli(&self) -> bool {
        self.is_builtin_pool() || self.is_explicit_only()
    }

    /// Whether this harness is one of the concrete CLI adapters supported for
    /// explicit harness dispatch (including `codex-app-server`).
    #[must_use]
    pub fn is_known_cli(&self) -> bool {
        ALL_CLI_HARNESSES.contains(&self.as_str())
    }
}

impl From<&str> for HarnessKind {
    fn from(s: &str) -> Self {
        match s {
            "claude-code" => HarnessKind::ClaudeCode,
            "codex-cli" => HarnessKind::CodexCli,
            "opencode" => HarnessKind::OpenCode,
            other => HarnessKind::Other(other.to_string()),
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for HarnessKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HarnessKind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(HarnessKind::from(s.as_str()))
    }
}

/// How the kernel reaches the execution target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdapterTransport {
    /// Spawn a CLI harness as a subprocess.
    CliWrap,
    /// Speak the protocol directly over HTTP. No workspace capabilities.
    DirectHttp,
}

impl AdapterTransport {
    /// Stable snake_case token matching the serde rename for this transport.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliWrap => "cli_wrap",
            Self::DirectHttp => "direct_http",
        }
    }
}

impl fmt::Display for AdapterTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Workspace permission level for a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sandbox {
    /// May read the workspace, may not modify anything.
    #[default]
    ReadOnly,
    /// May modify files inside the working directory.
    Write,
    /// Unrestricted. Dangerous; reserve for isolated worktrees.
    Full,
}

impl Sandbox {
    /// Stable kebab-case token matching the serde rename for this sandbox.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Write => "write",
            Self::Full => "full",
        }
    }

    /// Whether this requested sandbox stays within `ceiling`.
    ///
    /// Keep the security ordering explicit instead of relying on enum
    /// declaration order: `read-only <= write <= full`.
    #[must_use]
    pub const fn is_within(self, ceiling: Self) -> bool {
        matches!(
            (self, ceiling),
            (Self::ReadOnly, _)
                | (Self::Write, Self::Write | Self::Full)
                | (Self::Full, Self::Full)
        )
    }

    /// Return the stricter of two sandbox ceilings.
    #[must_use]
    pub const fn restrict_with(self, other: Self) -> Self {
        if self.is_within(other) { self } else { other }
    }
}

impl std::fmt::Display for Sandbox {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A resolved execution target: the four layers, pinned.
///
/// This is the loggable identity of "where a run went". It carries no
/// credentials and is safe to serialize into the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub provider: ProviderId,
    pub protocol: Protocol,
    /// `None` = direct chat with no workspace capabilities.
    pub harness: Option<HarnessKind>,
    pub model: ModelId,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.harness {
            Some(h) => write!(
                f,
                "{}/{} via {} ({})",
                self.provider, self.model, h, self.protocol
            ),
            None => write!(f, "{}/{} ({})", self.provider, self.model, self.protocol),
        }
    }
}

/// A secret string with redacted `Debug`/`Display`.
///
/// Deliberately *not* `Serialize` — secrets must never reach the ledger or
/// any other persisted record.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    /// Access the raw value. Call sites should be easy to audit.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// How the credential is presented on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStyle {
    /// `Authorization: Bearer <key>` (OpenAI-style; also what some
    /// Anthropic-compatible endpoints require via auth-token env).
    Bearer,
    /// `x-api-key: <key>` header (Anthropic-style).
    XApiKey,
}

impl AuthStyle {
    /// Stable snake_case token matching the serde rename for this auth style.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::XApiKey => "x_api_key",
        }
    }
}

impl fmt::Display for AuthStyle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Credential material for one endpoint.
#[derive(Debug, Clone)]
pub struct AuthMaterial {
    pub style: AuthStyle,
    pub secret: Secret,
}

/// Whether `base_url` overrides the endpoint a harness or client would use.
///
/// An empty string and a whitespace-only string, including one that is only
/// a tab or a newline, are not overrides. A URL that still has a host after
/// surrounding spaces is an override. This does not trim or rewrite the
/// stored value.
#[must_use]
pub fn base_url_is_endpoint_override(base_url: &str) -> bool {
    !base_url.trim().is_empty()
}

/// A reachable endpoint: base URL plus optional credential.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub base_url: String,
    /// `None` = the harness authenticates natively (its own login/subscription).
    pub auth: Option<AuthMaterial>,
}

impl Endpoint {
    /// Whether [`Self::base_url`] overrides the endpoint a harness or client
    /// would use. See [`base_url_is_endpoint_override`].
    #[must_use]
    pub fn has_base_url_override(&self) -> bool {
        base_url_is_endpoint_override(&self.base_url)
    }
}

/// Everything the kernel needs to execute against one target:
/// identity + endpoint + generation parameters + transport.
#[derive(Debug, Clone)]
pub struct BoundTarget {
    pub target: Target,
    pub transport: AdapterTransport,
    /// `None` only makes sense for `CliWrap` targets whose harness uses its
    /// own native authentication.
    pub endpoint: Option<Endpoint>,
    pub params: crate::task::GenParams,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn base_url_override_ignores_whitespace_only_values() {
        for blank in ["", "   ", "\t", "\n", " \t\n ", "\r\n"] {
            assert!(
                !base_url_is_endpoint_override(blank),
                "{blank:?} is not an endpoint override"
            );
            let endpoint = Endpoint {
                base_url: blank.into(),
                auth: None,
            };
            assert!(!endpoint.has_base_url_override(), "{blank:?}");
        }
        for override_url in ["https://relay.example/v1", " https://relay.example/v1 "] {
            assert!(
                base_url_is_endpoint_override(override_url),
                "{override_url:?}"
            );
            let endpoint = Endpoint {
                base_url: override_url.into(),
                auth: None,
            };
            assert!(endpoint.has_base_url_override(), "{override_url:?}");
            assert_eq!(endpoint.base_url, override_url);
        }
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = Secret::new("sk-super-secret");
        assert_eq!(format!("{s:?}"), "Secret(***)");
    }

    #[test]
    fn auth_style_tokens_match_serde_snake_case() {
        assert_eq!(AuthStyle::Bearer.as_str(), "bearer");
        assert_eq!(AuthStyle::XApiKey.to_string(), "x_api_key");
    }

    #[test]
    fn harness_kind_roundtrip() {
        for name in ["claude-code", "codex-cli", "opencode", "weird-shell"] {
            let kind = HarnessKind::from(name);
            assert_eq!(kind.as_str(), name);
            let json = serde_json::to_string(&kind).unwrap();
            let back: HarnessKind = serde_json::from_str(&json).unwrap();
            assert_eq!(kind, back);
        }
    }

    #[test]
    fn sandbox_ceiling_order_is_explicit_and_closed() {
        assert!(Sandbox::ReadOnly.is_within(Sandbox::ReadOnly));
        assert!(Sandbox::ReadOnly.is_within(Sandbox::Write));
        assert!(Sandbox::ReadOnly.is_within(Sandbox::Full));
        assert!(!Sandbox::Write.is_within(Sandbox::ReadOnly));
        assert!(Sandbox::Write.is_within(Sandbox::Write));
        assert!(Sandbox::Write.is_within(Sandbox::Full));
        assert!(!Sandbox::Full.is_within(Sandbox::ReadOnly));
        assert!(!Sandbox::Full.is_within(Sandbox::Write));
        assert!(Sandbox::Full.is_within(Sandbox::Full));

        assert_eq!(Sandbox::Full.restrict_with(Sandbox::Write), Sandbox::Write);
        assert_eq!(
            Sandbox::ReadOnly.restrict_with(Sandbox::Full),
            Sandbox::ReadOnly
        );
    }

    #[test]
    fn target_display_reads_naturally() {
        let t = Target {
            provider: ProviderId::new("anthropic"),
            protocol: Protocol::AnthropicMessages,
            harness: Some(HarnessKind::ClaudeCode),
            model: ModelId::new("claude-opus-4-8"),
        };
        assert_eq!(
            t.to_string(),
            "anthropic/claude-opus-4-8 via claude-code (anthropic_messages)"
        );
    }

    #[test]
    fn sandbox_tokens_match_serde_kebab_case() {
        assert_eq!(Sandbox::ReadOnly.as_str(), "read-only");
        assert_eq!(Sandbox::Write.to_string(), "write");
        assert_eq!(Sandbox::Full.as_str(), "full");
    }

    #[test]
    fn protocol_tokens_match_serde_snake_case() {
        assert_eq!(Protocol::OpenaiChat.as_str(), "openai_chat");
        assert_eq!(Protocol::OpenaiResponses.to_string(), "openai_responses");
        assert_eq!(Protocol::AnthropicMessages.as_str(), "anthropic_messages");
        assert_eq!(Protocol::Gemini.as_str(), "gemini");
        for protocol in [
            Protocol::OpenaiChat,
            Protocol::OpenaiResponses,
            Protocol::AnthropicMessages,
            Protocol::Gemini,
        ] {
            let json = serde_json::to_string(&protocol).unwrap();
            assert_eq!(json, format!("\"{}\"", protocol.as_str()));
            assert_eq!(serde_json::from_str::<Protocol>(&json).unwrap(), protocol);
        }
    }

    #[test]
    fn adapter_transport_tokens_match_serde_snake_case() {
        assert_eq!(AdapterTransport::CliWrap.as_str(), "cli_wrap");
        assert_eq!(AdapterTransport::DirectHttp.to_string(), "direct_http");
    }

    #[test]
    fn harness_kind_pool_and_explicit_only_classification() {
        assert_eq!(
            EXPLICIT_ONLY_HARNESSES,
            &[
                "opencode",
                "cursor-cli",
                "grok-build",
                "kimi-code",
                "codebuddy",
                "agy",
            ]
        );

        for builtin in [HarnessKind::ClaudeCode, HarnessKind::CodexCli] {
            assert!(builtin.is_builtin_pool());
            assert!(!builtin.is_explicit_only());
            assert!(builtin.is_supported_cli());
        }

        assert!(!HarnessKind::OpenCode.is_builtin_pool());
        assert!(HarnessKind::OpenCode.is_explicit_only());
        assert!(HarnessKind::OpenCode.is_supported_cli());

        for name in EXPLICIT_ONLY_HARNESSES {
            let from_str = HarnessKind::from(*name);
            assert!(!from_str.is_builtin_pool(), "{name}");
            assert!(from_str.is_explicit_only(), "{name}");
            assert!(from_str.is_supported_cli(), "{name}");

            let other = HarnessKind::Other((*name).to_owned());
            assert!(!other.is_builtin_pool(), "Other({name})");
            assert!(other.is_explicit_only(), "Other({name})");
            assert!(other.is_supported_cli(), "Other({name})");
        }

        // Case-sensitive lowercase only, and unknown names stay unsupported.
        for rejected in [
            "OpenCode",
            "OPENCODE",
            "Cursor-Cli",
            "GROK-BUILD",
            "KIMI-CODE",
            "CodeBuddy",
            "AGY",
            "custom-shell",
            "",
        ] {
            let kind = HarnessKind::from(rejected);
            assert!(!kind.is_builtin_pool(), "{rejected}");
            assert!(!kind.is_explicit_only(), "{rejected}");
            assert!(!kind.is_supported_cli(), "{rejected}");
            assert!(!kind.is_known_cli(), "{rejected}");
            assert_eq!(kind.capabilities(), HarnessCapabilities::unsupported());
            assert!(!kind.supports_native_resume(), "{rejected}");
        }
    }

    #[test]
    fn harness_capabilities_matrix_matches_adapter_contracts() {
        assert_eq!(
            ALL_CLI_HARNESSES,
            &[
                "claude-code",
                "codex-cli",
                "codex-app-server",
                "cursor-cli",
                "grok-build",
                "kimi-code",
                "codebuddy",
                "opencode",
                "agy",
            ]
        );

        for name in ALL_CLI_HARNESSES {
            let kind = HarnessKind::from(*name);
            assert!(kind.is_known_cli(), "{name}");
            let caps = kind.capabilities();
            assert!(caps.native_resume, "{name} should support native resume");
            assert!(
                kind.supports_native_resume(),
                "{name} supports_native_resume"
            );
            assert!(!caps.mcp_http, "{name} mcp_http stays honestly false");
            assert!(!caps.image_input, "{name} image_input stays honestly false");
            assert!(
                !caps.supported_sandboxes.is_empty(),
                "{name} must declare at least one sandbox"
            );
        }

        // Streaming adapters vs one-shot adapters.
        for streaming in [
            "claude-code",
            "codex-cli",
            "codex-app-server",
            "cursor-cli",
            "grok-build",
            "kimi-code",
        ] {
            assert!(
                HarnessKind::from(streaming).capabilities().streaming,
                "{streaming} supports streaming"
            );
        }
        for oneshot in ["opencode", "codebuddy", "agy"] {
            assert!(
                !HarnessKind::from(oneshot).capabilities().streaming,
                "{oneshot} does not implement streaming yet"
            );
        }

        // Sandbox restrictions per adapter.
        let cursor = HarnessKind::from("cursor-cli").capabilities();
        assert!(cursor.supports_sandbox(Sandbox::ReadOnly));
        assert!(!cursor.supports_sandbox(Sandbox::Write));
        assert!(cursor.supports_sandbox(Sandbox::Full));

        let grok = HarnessKind::from("grok-build").capabilities();
        assert!(!grok.supports_sandbox(Sandbox::ReadOnly));
        assert!(grok.supports_sandbox(Sandbox::Write));
        assert!(grok.supports_sandbox(Sandbox::Full));

        let agy = HarnessKind::from("agy").capabilities();
        assert!(agy.supports_sandbox(Sandbox::ReadOnly));
        assert!(!agy.supports_sandbox(Sandbox::Write));
        assert!(!agy.supports_sandbox(Sandbox::Full));

        for full_matrix in [
            "claude-code",
            "codex-cli",
            "codex-app-server",
            "kimi-code",
            "codebuddy",
            "opencode",
        ] {
            let caps = HarnessKind::from(full_matrix).capabilities();
            assert!(caps.supports_sandbox(Sandbox::ReadOnly), "{full_matrix}");
            assert!(caps.supports_sandbox(Sandbox::Write), "{full_matrix}");
            assert!(caps.supports_sandbox(Sandbox::Full), "{full_matrix}");
        }

        // Reasoning effort support: the declared level set per adapter, with
        // the boolean advertisement derived from it.
        let low_to_max = Effort::ALL.as_slice();
        let low_to_xhigh = &Effort::ALL[..4];
        let low_to_high = &Effort::ALL[..3];
        for (harness, expected) in [
            ("claude-code", low_to_max),
            ("codex-cli", low_to_xhigh),
            ("codex-app-server", low_to_xhigh),
            ("grok-build", low_to_max),
            ("agy", low_to_high),
            ("cursor-cli", &[][..]),
            ("kimi-code", &[][..]),
            ("codebuddy", &[][..]),
            ("opencode", &[][..]),
            ("unknown-harness", &[][..]),
        ] {
            let caps = HarnessKind::from(harness).capabilities();
            assert_eq!(caps.supported_efforts, expected, "{harness}");
            assert_eq!(caps.reasoning_effort(), !expected.is_empty(), "{harness}");
            for effort in Effort::ALL {
                assert_eq!(
                    caps.supports_effort(effort),
                    expected.contains(&effort),
                    "{harness} {effort}"
                );
            }
        }
        // Support classification and caller-facing wording.
        let codex = HarnessKind::CodexCli;
        assert_eq!(
            codex.effort_support(Effort::Xhigh),
            EffortSupport::Supported
        );
        assert_eq!(
            codex.effort_support(Effort::Max),
            EffortSupport::UnsupportedLevel
        );
        assert_eq!(
            HarnessKind::from("cursor-cli").effort_support(Effort::Low),
            EffortSupport::NotMapped
        );
        assert_eq!(
            codex.unsupported_effort_message(Effort::Max),
            "harness `codex-cli` does not support effort `max` (supported levels: low, medium, \
             high, xhigh); choose a supported level or remove `effort` from the profile params"
        );
        // A level chosen for one request points at the request, not the profile.
        assert_eq!(
            codex.unsupported_request_effort_message(Effort::Max),
            "harness `codex-cli` does not support effort `max` (supported levels: low, medium, \
             high, xhigh); choose a supported level for this request"
        );
        assert_eq!(
            HarnessKind::from("cursor-cli").unsupported_request_effort_message(Effort::High),
            "harness `cursor-cli` does not support effort `high` (supported levels: none; it \
             maps no effort level); send the request without an effort level"
        );
        let unmapped = HarnessKind::from("kimi-code").unsupported_effort_message(Effort::High);
        assert!(unmapped.contains("`kimi-code`"), "{unmapped}");
        assert!(unmapped.contains("supported levels: none"), "{unmapped}");
        let ignored = HarnessKind::from("opencode").ignored_effort_message(Effort::Medium);
        assert!(
            ignored.contains("`opencode`") && ignored.contains("ignoring effort `medium`"),
            "{ignored}"
        );
        for message in [&unmapped, &ignored] {
            assert!(!message.contains("sandbox"), "{message}");
        }

        // Only Claude Code and Grok Build accept `max`.
        for harness in ALL_CLI_HARNESSES {
            assert_eq!(
                HarnessKind::from(*harness)
                    .capabilities()
                    .supports_effort(Effort::Max),
                matches!(*harness, "claude-code" | "grok-build"),
                "{harness}"
            );
        }

        // Both OpenCode spellings yield identical capabilities.
        assert_eq!(
            HarnessKind::OpenCode.capabilities(),
            HarnessKind::Other("opencode".into()).capabilities()
        );
    }
}
