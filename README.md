![Vyane — Open-Source Multi-Model Routing Engine](assets/readme-hero.webp)

# Vyane

**Run coding agents and model APIs through one Rust CLI.**

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Español](README.es.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Português (Brasil)](README.pt-BR.md)

For developers who use more than one coding agent or model provider: give your targets names, send a task to one or several, and keep the results and attempt history together. Use Claude Code or Codex CLI for coding tasks, or call a model API directly for text responses.

> **Early development.** Source installation only across an 18-crate Rust workspace (`0.1.0`, MSRV Rust 1.88, MIT OR Apache-2.0); APIs are unstable and some capabilities remain opt-in, partial, or unwired library modules. Explicit single-target `--resume` works for supported read-only CLI harnesses, while logical-session native resume, Linux daemon native session resume, OS-level cross-platform sandboxing, and automatic restart replay remain incomplete. See [current boundaries](docs/PROJECT-STATUS.md).

## See it run

[Run the terminal demo](docs/EXAMPLES.md): the installed CLI dispatches a task, broadcasts to two targets, then recovers from a scripted primary failure. It uses local HTTP fixtures, needs no keys, and makes no live-model calls.

```text
Local HTTP fixtures only; no live model calls.
dispatch: fixture: chat-model; recorded attempts=1
broadcast: 2 separate successful results (chat-model, review-model)
failover: fixture: review-model; recorded attempts=2
```

## Three ways to use it

| When you want to… | Use | What you get |
| --- | --- | --- |
| Run a task with a chosen agent or model | [`dispatch --target chat`](docs/EXAMPLES.md#one-task-one-target) | One result and a local run record. Coding harnesses require separate installation and setup. |
| Compare answers to the same prompt | [`broadcast --targets chat,review`](docs/EXAMPLES.md#one-prompt-several-targets) | Concurrent runs with separate results (add `--compare` for local lexical and speed stats); you judge the answers. |
| Try a configured backup when a call fails | [`dispatch --target resilient`](docs/EXAMPLES.md#an-explicit-backup) | An ordered failover chain for eligible errors, with each attempt recorded. This is not session handoff. |

## Quickstart

**1. Install from source.** Requires stable Rust/Cargo (minimum Rust 1.88) and a C/C++ build toolchain. CI checks Linux, macOS and Windows builds/tests. On Windows, follow the [MSVC setup and feature boundaries](docs/WINDOWS.md); full Windows feature parity is not claimed.

```sh
git clone https://github.com/eosphor-ai/vyane.git
cd vyane
cargo install --locked --path crates/vyane-cli --root ./target/install
VYANE="$PWD/target/install/bin/vyane"
"$VYANE" --version
```

Expected version: `vyane 0.1.0`. The binary stays inside this checkout, so an existing `vyane` on your PATH is not replaced. Keep this shell open.

**2. Get a first result without keys.** The bundled example only previews routing; it sends no model request.

```sh
"$VYANE" --config docs/examples/offline.toml check
"$VYANE" --config docs/examples/offline.toml route "Explain this function" --json
```

Look for the `offline` profile and `"selection_key": "offline"` in the JSON. Its endpoint is deliberately invalid; do not dispatch to it.

**3. Connect your own target.** Follow [provider setup](docs/QUICKSTART.md#configure-a-real-target), then try the [three examples](docs/EXAMPLES.md). Supply your own model access and credentials; real calls may incur provider charges. The offline preview does not validate a live provider.

## What works today

### Wired CLI and active runtime

| Available in the CLI and wired runtime | Boundary |
| --- | --- |
| Dispatch, broadcast, explicit failover, streaming, NDJSON events, explicit `--resume`, and opt-in rules manifests (`dispatch`, `broadcast`, `--compare`, `--stream`, `--events ndjson`, `--resume`, `--rules-manifest`) | Direct HTTP returns model text (OpenAI Chat, OpenAI Responses, Anthropic Messages, Gemini `generateContent` / SSE `streamGenerateContent` via `Protocol::Gemini` and `x-goog-api-key`); it does not attach local files or provide shell tools, and CLI harnesses, native tool loops, and hosted web search stay closed to Gemini. `broadcast --compare` adds opt-in local lexical and speed statistics for up to 64 completed text results without extra model calls (`--json` emits `{ results, comparison }`). `--events ndjson` emits `vyane-dispatch-events.v1` lines (`start`, `text_delta`, `reasoning_delta`, `tool_use`, `tool_result`, optional `usage`, and terminal `result` or `error`). `--resume <native_session_id>` continues one read-only CLI harness session (`claude-code`, `codex-cli`, `cursor-cli`, or `grok-build`) checked by `validate_explicit_native_resume` and `assert_resume_handle`; it is rejected for `--target auto`, `--session`, `--detach`, failover chains, and non-read-only sandboxes. `--rules-manifest <PATH>` (or `VYANE_RULES_MANIFEST`, with optional `--rules-target`) loads schema-v1 rules via `VyaneService::with_rules_manifest` on `dispatch`, `broadcast`, and `serve`, failing closed (exit 2) when invalid and performing zero I/O when omitted. Default dispatch is `Dispatcher::dispatch` (zero same-target retries, no supervision monitor); `Dispatcher::dispatch_with_options` adds those controls only when a Rust caller sets `DispatchExecutionOptions`. |
| `init` and `profile` | `vyane init` writes a starter file through `render_starter_config_toml` and `write_starter_config`. `vyane profile list`, `show`, `plan`, and `write` read non-secret metadata, print `plan_profile_activation`, or edit one existing profile through `apply_profile_edit`. They do not start a harness. |
| Claude Code and Codex CLI, plus explicit harnesses on opt-in, with `AGENTS.md` preamble and factory guards | Default pools are `ClaudeCodeHarness` and `CodexCliHarness` subprocesses (not Codex App Server RPC or a direct Claude Agent SDK; `CodexAppServerHarness` is available via explicit `AssemblerFactory::make_codex_app_server` and opt-in `AssemblerFactory::make_codex_app_server_with_sandbox` outside the default pool and CLI), launched via `vyane_core::binaries` (Windows `PATHEXT` executables, no script-host or implicit-CWD lookup, forwarding `.cmd`/`.bat` unwrap, BatBadBut refusal). Both default stream parsers resolve `call_id`/`tool_use_id`-only `ToolResult` events back to the called tool name via a bounded 1024-entry index per run. `dispatch --allow-explicit-harness` admits one named non-`auto` target of `opencode`, `cursor-cli`, `grok-build`, `kimi-code`, `codebuddy`, or `agy` through `AssemblerFactory::make_explicit`; it is rejected for `--target auto`, `--detach`, and failover chains containing an explicit-only harness, and works with `--stream` and `--events` (Cursor CLI and Grok Build stream `stream-json`; non-streaming harnesses run without deltas). Grok Build still refuses `read-only` and pinned workdirs through `vyane dispatch`, and on Windows `Write`/`Full` writes a private temp file outside every git work tree and passes `--always-approve`. `AgyHarness` requires Linux `bwrap`. All seven named CLI adapters (`claude-code`, `codex-cli`, `cursor-cli`, `grok-build`, `kimi-code`, `opencode`, `codebuddy`) prepend bounded workspace `AGENTS.md` instructions (4096 UTF-8 bytes, keeping nearer files when nested) via `compose_prompt_with_agents_md`; `AgyHarness` and `GenericCliHarness` do not. `AssemblerFactory::check_target_capability` rejects base URLs with embedded userinfo and mismatched declared `adapter_provider`/`chat_transport` via `adapter_can_handle_chat_transport` (including `gemini` / `gemini_rest`), and logs only sanitized `EndpointIdentity`. You supply the CLI; default CLI pool adapters do not wrap spawns with the opt-in `vyane_harness::sandbox` Seatbelt/Landlock policy builders (opt-in macOS `/usr/bin/sandbox-exec` wrapping is wired only via `ResidentChild::spawn_with_sandbox`, `CodexAppServerHarness::with_sandbox_wrap`, and `AssemblerFactory::make_codex_app_server_with_sandbox` outside default pools and the CLI), Linux Landlock remains validation-only, and there is no Windows OS sandbox. |
| Profile routing, local history, archives, provenance, and quota file views | `route`, `check`, `history` (`--stats`, `--outcomes`, `--include-archives`, `--provenance`), `archive` (monthly `.jsonl.gz` rotation sharing a sibling `.{file}.vyane-lock` lock with `JsonlLedger`), `export`, `clean`, `feedback`, `quota-snapshot`, `quota fee`, and `quota equiv`. Routing follows your configuration. `--provenance` reads `pricing_source` (`lookup_price_source`, `real_metered_spend_usd`) without changing stored `cost_usd`. `quota-snapshot` prints `quota_snapshot_read_view` without probing providers; `quota fee` and `quota equiv` call `subscription_fee` and `quota_equiv` on a caller-supplied file. Routing and cost accounting do not call those modules. |
| Windows Job Object containment, orphan reaping, `localipc` daemon stop, and `securefile` | Harness spawns (`spawn_with_job`, including `ResidentChild` used by `CodexAppServerHarness`) and `vyane goal verify` / satisfied `cmd:` re-runs (`popen_contained`) place children in a `JobObject` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and `EnvPolicy` matches Windows names ASCII-case-insensitively. `vyane daemon start`/`stop` on Windows uses `LoopbackDatagramListener` and `send_loopback_datagram` (`stop:<instance_id>`) with `kill_exact_process_by_fingerprint` (`windows:<boot id>:<creation FILETIME>`) fallback; a missing or mismatched fingerprint refuses force kill. Only `vyane daemon stop` calls `kill_exact_process_by_fingerprint`. `vyane task cancel` checks identity (`verify_controller_identity` or `verify_identity`) and calls `signal_group`, which is a no-op off Unix, so Windows `vyane task cancel` does not terminate the worker. `FsSessionStore`, daemon control files, and SQLite openers (`vyane-task` `tasks.sqlite3` and `dispatch.db`, `vyane-message`, `vyane-agent`, `vyane-goal`) use `vyane_core::securefile` (private DACL, symlink/junction refusal); live ledger and audit JSONL files lock on sibling `.{file}.vyane-lock` files. `detect_sandbox_capabilities` reports `WindowsJobObject` as process-tree containment only: there is no Windows OS sandbox (AppContainer, restricted token, or Landlock equivalent). See [Windows boundaries](docs/WINDOWS.md). |
| CLI, REST, MCP (stdio & loopback HTTP), ACP, and local workflow, goal, lease, and inbox entry points | `vyane serve` (bearer-authenticated loopback REST, including authenticated, loopback-enforced, redacted `POST /v1/decompose` mirroring `vyane_decompose` with `deny_unknown_fields`, pre-storage validation, zero-storage `dry_run`, read-only local-owner live execution, and `dependency_context` defaulting to `true`, read-only `GET /v1/sessions/:id` returning a redacted `SessionView`, single-use `/v1/approvals` tickets, and opt-in HMAC-SHA256 signed webhook intake via `--webhook-secret-env NAME` mounting `POST /v1/webhooks/{source}` and Bearer-protected `GET /v1/webhooks`), `vyane decompose` (opt-in layered decomposition via `DecomposeRunner`, supporting `--plan-json`/`--plan-file`, `--dry-run` layer preview, `--no-dependency-context` opt-out of upstream direct-dependency outputs in downstream subtask prompts, `--planner`, `--synthesizer`, `--max-subtasks`, `--max-layers`, `--max-concurrency`, and `--json` emitting `vyane-decompose.v1` without task or subtask instructions), `vyane mcp` (15 tools including `vyane_roundtable`, `vyane_decompose` with optional `dependency_context` defaulting to `true`, `vyane_session_inspect`, `vyane_check` with optional `include_capabilities=true`, and workflow control over stdio by default, or opt-in loopback HTTP/1.1 via `--http <ADDR>`, `--bearer-env`, and `--http-path` enforcing a mandatory loopback `Host` allowlist; base `VyaneMcpServer::new` / `run_http` exposes 12) and `vyane mcp-smoke` (default `--tool-limit 15`), `vyane daemon`, `vyane workflow`, `vyane goal`, `vyane task` (detached-run metadata in `tasks.sqlite3`, plus `vyane task lease` and `vyane task schedule` in a separate `dispatch.db` via `SqliteDispatchStore`), `vyane a2a` (local SQLite inbox), `vyane presence`, `vyane waiting`, `vyane wake-dlq` (read-only inspection of persisted `FileDeadLetterStore` snapshots, with `--summary` for path-free/payload-free aggregate counts by failure class, mutually exclusive with `--limit` exiting 2), `vyane liveness sandbox-orphans` (procfs read, unavailable off Linux unless `--proc-root` is passed), and `vyane acp`. By default `vyane acp` serves the canned stdio stub (`loadSession: false`, empty `sessionCapabilities`, `mcpCapabilities: {http:false, sse:false}`, no child process, no config/dispatch/model/database); opt-in gates (`VYANE_ACP_PERMISSION=ask`, `VYANE_ACP_MCP_HTTP=1` non-blocking dial, `VYANE_ACP_WARM_IDLE` + `VYANE_ACP_WARM_MAX` default 32, `VYANE_ACP_JOB`, `VYANE_ACP_CONFIG=1`) stay off by default, while opt-in `VYANE_ACP_REAL=1` or `VYANE_ACP_BACKEND=service` (with optional `VYANE_ACP_TARGET` and `VYANE_ACP_SESSION_STORE=1`) streams real dispatch events via `project_session_update`, cancels in-flight prompts, and advertises `loadSession: true` for `session/load` (`session/resume` and `session/fork` stay method-not-found). The Linux daemon also opens `DaemonAgentHost`; a Windows daemon runs workflows, `resident_broker`, and optional goals. See the [CLI guide](docs/CLI-GUIDE.md). |

### Opt-in Rust APIs and unwired library modules

These capabilities live in the 18-crate workspace. The first group has real cross-crate callers when a Rust embedder or opt-in gate enables them, while default CLI commands leave them off. The second group is compiled and tested with no product or CLI caller yet:

| Crate / module | Actual wiring boundary on this commit |
| --- | --- |
| `vyane-config::{security::scan_text, policy::check_policy}` and `vyane-ledger::{audit, directory_lock}` | Opt-in on `VyaneService::dispatch_with_options` when `ServiceDispatchOptions` sets `security`, `policy`, `audit_path`, or `directory_lock`. `vyane dispatch` and `vyane serve` use default `dispatch` and leave those fields unset. |
| `vyane-config::caller_exclusion::effective_exclusions` | Called by `vyane-service::{effective_caller_exclusions, route_task_with_exclusions}`. `plan_dispatch` uses `route_task` and no CLI command enables caller exclusion. |
| `vyane-router::{dag, decompose}` and `vyane-workflow::workflow_plan_from_decomposition` | `vyane-workflow` compiles a checked `DecompositionPlan` into a runnable `WorkflowPlan` via `topological_layers` and `route_task` (rejecting cycles and unknown dependencies); that workflow compiler is not yet exposed as a `vyane route` or `vyane workflow` CLI subcommand. Strict plan validation and planner prompt builders are wired into opt-in `vyane decompose`, REST `POST /v1/decompose`, and MCP `vyane_decompose` via `vyane-service::DecomposeRunner`. |
| `vyane-quota::{QuotaSnapshotRunner::{refresh, refresh_enriched}, refresh_failures, enrichment}` | `refresh` records consecutive connector failures on a caller-owned `QuotaRefreshFailureTracker`; `refresh_enriched` also allocates configured `subscription_fee` records and builds `quota_equiv` windows into `QuotaRefreshReport`. Not called by `vyane quota-snapshot`, routing, or cost accounting. |
| `vyane-broker::{wake_envelope, wake_policy, wake_delivery, wake_http}` | `WakeConsumer`, `WakeDeliveryAdapter` (implements `DeliveryAdapter`), and fail-closed loopback-default `WebhookWakeSink` plug into the broker pump when constructed by a Rust caller. `vyane daemon`'s `resident_broker_default` registers no adapters by default. |
| `vyane-protocol::codex_app_server` and `vyane-harness::CodexAppServerHarness` | JSON-RPC 2.0 frame codec (tolerating unknown id-less notifications via `ServerNotice::Unknown`) and resident `codex app-server` adapter (`ResidentChild` / `JobObject`, `thread/start` & `thread/resume`, `turn/interrupt`, fail-closed approval decline unless `with_approval_handler` is set, and opt-in `with_sandbox_wrap` via `ResidentChild::spawn_with_sandbox`). Explicitly wired via `vyane-service::AssemblerFactory::make_codex_app_server` and opt-in `make_codex_app_server_with_sandbox`; default pools, `--allow-explicit-harness`, and the CLI do not call either. |
| `vyane-config::secret_broker` (`SecretBroker`) | In-memory single-use secret grant state machine (`unbound -> pending -> fulfilled -> consumed`, wiping secret bytes on release/cancel/expiry, fail-closed on reuse, mismatch, expiry, or full table). Opt-in on `VyaneService::with_secret_broker` (`RunSecretLease`, `RunCredentialOffer`); disabled by default and not called by the CLI. |
| `vyane-harness::sandbox` (`seatbelt`, `landlock`, `detect_sandbox_capabilities`, `SandboxWrapConfig`) | Opt-in macOS Seatbelt SBPL / `sandbox-exec` argv builder (verified by 5 macOS `sandbox-exec` smoke tests), plain-data Linux Landlock ABI 1–6 ruleset validator (no kernel syscalls or spawn enforcement yet), and host backend detection (`Bubblewrap`, `Landlock`, `Seatbelt`, `WindowsJobObject`). `VyaneService::self_check` / `sandbox_capability_report` expose a path-free host sandbox report while leaving `check_config` unchanged. Opt-in `SandboxWrapConfig` (`prepare_sandboxed_command`) is wired into `CommandSpec`, `RunControl`, `ResidentChild::spawn_with_sandbox` (`ResidentChild::spawn` stays unchanged with `None`), `CodexAppServerHarness::with_sandbox_wrap`, and `AssemblerFactory::make_codex_app_server_with_sandbox` (outside default pools, `--allow-explicit-harness`, and the CLI): disabled by default, executes via macOS `/usr/bin/sandbox-exec` direct argv (no shell) when enabled, and fails closed before spawn on Linux/Windows or invalid policies; default CLI pool adapters leave it disabled and there is no Windows OS sandbox. |
| `vyane-protocol::a2a_http` (`A2aHttpClient`, `A2aHttpServer`, `AgentCard`) | Fail-closed authenticated HTTP A2A client (`tasks/send`, `tasks/get`, `tasks/cancel`, `/.well-known/agent.json` Agent Card discovery; loopback-only by default with optional HTTPS host allowlist, 200,000-byte cap, no redirects/proxies/userinfo) and loopback HTTP/1.1 helper enforcing a mandatory loopback `Host` header allowlist. Streaming and push delivery remain planned; separate from local SQLite `vyane a2a`. |
| `vyane-cli::daemon::tick_due_schedules` | Revision-guarded embedding hook that advances due `SqliteDispatchStore` interval schedules via `mark_triggered` while respecting `max_concurrency`. The default `vyane daemon` loop is unchanged. |
| `vyane-goal::roundtable` (`RoundtableSession`) | Deterministic multi-participant consensus machine (2–16 participants, 1–16 rounds, fail-closed veto retaining all dissent reasons, fixed-point secret redaction, replayable JSON snapshots; no model calls or sockets). Standalone library not yet wired into `vyane goal` CLI or daemon. |
| `vyane-kernel::collab` and `vyane-service::CollaborationRunner` | `vyane-kernel::collab` provides the pure, zero-I/O bounded `CollaborationSession` state machine for `review`, `consensus`, and `debate` patterns (1..=16 rounds and participants, strictly sequential 1-based rounds). `vyane-service` wires it through opt-in `CollaborationRunner`, `CollaborationExecutor`, `ServiceCollaborationExecutor`, `CollaborationRequest`, `CollaborationResult`, `CollaborationRunError`, and the closed `VERDICT:` parser (`parse_round_outcome`): validates task and session before any turn, dispatches each turn via `VyaneService::dispatch` in a read-only sandbox with explicit `target:<provider>/<model>` routing, enforces exact 4-layer `Target` fidelity (rejecting harness-backed participants and provider/protocol/model mismatches before dispatch), appends bounded UTF-8 safe `round_context` by default, honors cancellation, and redacts `Debug`/error output. Ordinary dispatch, broadcast, CLI, REST, MCP, and `collab.terminal` event-log wiring are not implemented yet. |
| `vyane-harness::GenericCliHarness`, `vyane-core::{adapter_clock, path_map}`, `vyane-ledger::attachments`, `profile_activation::is_official_claude_login_profile` | Compiled and tested library modules with no product or CLI caller on the paths above. |

Resident execution, durable workflows, and local goals are evolving. Native runs on the Linux daemon are fresh and sessionless; logical-session native resume, native approval/session resume, wired OS-level Landlock/Seatbelt enforcement on default harness spawns, Windows OS sandboxing, and automatic restart replay remain open. Owner fields and loopback authentication do not provide hostile same-user or multi-user isolation. See [status and limits](docs/PROJECT-STATUS.md) before building on these surfaces.

## Go deeper

- [Documentation site](https://docs.zleo.ai/vyane/open-source) · [Architecture and target model](docs/ARCHITECTURE.md) · [Configuration reference](profiles.example.toml) · [CLI, REST and MCP guide](docs/CLI-GUIDE.md)
- [Windows build and boundaries](docs/WINDOWS.md) · [Capability matrix and reproducible evidence](docs/PROJECT-STATUS.md#relationship-to-python-vyane) · [Roadmap](docs/ROADMAP.md)
- [Changelog](docs/CHANGELOG.md) · [Version and release policy](docs/RELEASING.md)

<details>
<summary>Evidence snapshot</summary>

The [public capability matrix](docs/parity/ORIGINAL-VYANE-PARITY.md) tracks 53 capabilities across eight domains: 7 implemented, 25 partial, 10 missing, 9 deliberately different or awaiting a decision, and 2 planned. The [sanitized manifest](docs/parity/fixtures/v1/manifest.json) contains 44 cases in 5 suites: 30 normalized matches and 14 open differences. These bounded checks are not a whole-system parity percentage.

</details>

This is the public Rust implementation of capabilities from the original private Python Vyane system. It is not a drop-in replacement: commands, configuration, stored sessions and workflows need individual migration checks. Do not share state directories without a documented migration path. Public contributors do not need the private source.

## Contribute and get help

Try an example, report a reproducible problem, improve a translation, or tackle a documented gap. Check [Issues](https://github.com/eosphor-ai/vyane/issues) and [open PRs](https://github.com/eosphor-ai/vyane/pulls), then read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Include a source revision and sanitized output; omit keys, private prompts and personal paths. Report vulnerabilities through [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Contributions use the same terms.

---

Source baseline: `e5086d06` · Workspace: `0.1.0` (18 crates, MSRV Rust 1.88) · Updated: 2026-12-08. English is authoritative; see [translation coverage and review status](docs/TRANSLATING.md). Roadmap milestones are not published releases.
