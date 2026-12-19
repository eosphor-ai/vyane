# CLI and service guide

Detailed examples extracted from the README. Start with the [quickstart](../README.md#quickstart).
Commands here assume the Rust `vyane` binary is on your PATH; if Python Vyane is
also installed, use the explicit Rust binary path from the quickstart.

## Protocol entry points

Vyane supports three front-ends that share the `vyane-service` layer. Each
exposes a different subset of operations; they are not interchangeable:

| protocol | command | use case |
|----------|---------|----------|
| **CLI** | `vyane dispatch --target prod "task"` | interactive / scripted one-shot runs |
| **REST API** | `vyane serve --addr 127.0.0.1:9721` | programmatic access from any HTTP client |
| **MCP** | `vyane mcp` (or `vyane mcp --http 127.0.0.1:8765`) | let other agents (Claude, Codex, …) call vyane as a tool over stdio or loopback HTTP |

The production CLI MCP surface (`vyane mcp`, over stdio or `--http`) contains
nineteen tools: dispatch, broadcast, `vyane_roundtable`, `vyane_collaborate`,
`vyane_decompose`, history, sessions, session inspect, `vyane_route`,
`vyane_check`, `vyane_workflow_plan`, `vyane_feedback`, `vyane_outcomes`,
authenticated durable workflow submit/status/cancel, and background task
list/status/cancel. The library's base server (`VyaneMcpServer::new`, also
used by `run_stdio` and `run_http`) contains thirteen tools; workflow
submit/status/cancel and the three task tools each require an injected control
port, so `with_workflow_control` alone exposes sixteen.
`vyane_collaborate` is described under [Bounded collaboration](#bounded-collaboration).
`vyane_roundtable` runs `RoundtableRunner` over two to eight `id=provider/model[@role]`
targets (`task`, `targets`, optional `max_rounds` 1–8, optional `converge_threshold`),
accepts no workdir, host path, or custom stance prompt, and omits the topic from
its response. `vyane_decompose` runs `DecomposeRunner` over a supplied `plan` or a
planner target (`task`, `target`, optional `planner`, `synthesizer`, `plan`,
`dry_run`, `max_subtasks` 1–16, `max_layers` 1–8, `max_concurrency` 1–8,
`dependency_context` boolean defaulting to `true` when omitted—`false` omits
upstream subtask outputs from downstream prompts while keeping layer order
unchanged), validates
every argument and supplied plan before any step runs (`dry_run=true` returns the
layer preview without calling a model), runs every step read-only with no workdir,
host path, sandbox, or custom system prompt fields, and returns `vyane-decompose.v1`
omitting the task and subtask instructions. Generic success payloads have a 1 MiB cap;
the two new diagnostics use stricter, smaller bounds. `vyane_route` is a
Rust-side deterministic preview extension, not a same-name parity claim
against the fixed reference baseline. `vyane_check` performs static
configuration analysis by default and does not probe a network endpoint, spawn a
harness, or validate a live credential; passing `include_capabilities=true`
appends a path-free `capabilities` object (`scope="runtime_capabilities"`) with
host sandbox backend status, rules-manifest digest/counts, and sanitized
per-profile endpoint metadata while keeping the tool count unchanged. Every success result shares the generic
output ceiling, but the legacy execution tools do not yet have the diagnostics'
uniform field-level input budgets. If execution completed but detail exceeded
the ceiling, dispatch/broadcast returns bounded run receipts with
`operation_status="completed"` and `detail_omitted=true`; callers must not retry
those receipts as though execution failed.

Workflow submission callers provide a canonical UUIDv7 plus a bounded self-contained
source bundle. The MCP layer cannot provide owner, controller, token, or an
execution path. The CLI freezes its own startup directory and re-authenticates
the exact resident daemon for every workflow operation. Responses contain only
the caller id, lifecycle state, and a closed failure code. Explicit step
workdirs and sandboxes above read-only are rejected before daemon contact. This is durable
workflow control, not general task, board, collaboration, or multi-principal
MCP parity.

`vyane_task_list`, `vyane_task_status` (`id`), and `vyane_task_cancel` (`id`)
manage this host's detached dispatch tasks, the ones `vyane dispatch --detach`
starts and `vyane task` lists. They see only the local owner's detached
dispatch rows: another owner's task, a REST task, or a workflow row is
`not_found`. `id` must be a canonical lowercase UUID. A task view has the same
fields as a REST `/v1/tasks` entry (`id`, `task_digest`, `target`, `state`,
timestamps, `revision`, `ledger_run_id`, `failure_code`, `persistence`) and never
the task text, paths, or raw errors. Reads use the same reconciliation as
`vyane task status` and never create the task database. `vyane_task_list`
returns `{ items, truncated }`: at most `limit` tasks (1 through 200, default
50), newest first, with `truncated` true when older tasks exist. Cancel runs
`vyane task cancel <id>` as a child process, so it takes the same
identity-verified path, and stops that child if it has not finished within 60
seconds (the tool then returns `unavailable`). It returns `{ confirmed, task }`
with the task as stored afterwards; `confirmed` is true when that state is
`cancelled` or `interrupted`, and false otherwise, for example when the task
had already finished or the cancel path refused to signal a worker it could
not verify. `confirmed` reports the stored task state, not proof that every
process has exited; `vyane task cancel` itself reports when process cleanup
could not be completed.

A detached worker that is lost mid-run (killed, crashed, or stopped by a
restart) never appends its own run record. Before it dispatches, a durable
worker writes the secret-free identity of the run (`run-plan.json` in its
private task directory: run id, start time, sandbox, first target, transport,
session and labels; no task text and no paths). When `vyane task status`,
`vyane task list`, `vyane task cancel` or the MCP task tools settle the task
`interrupted` with `worker_lost`, they append one terminal run record with
status `interrupted` and `error` `worker_lost` for that run id, so `history`
shows the run. Use `vyane history --status interrupted --json` to list these
runs separately from errors and cancellations. The append is skipped when the
worker had already appended a record for that run id, and the check runs
under the ledger lock, so repeated and concurrent reads leave exactly one
record. A worker lost before it dispatched has no plan and no run record.
The duplicate check looks only at the live ledger, not the history archive.

These three tools exist only on the `vyane mcp` server, stdio or `--http`;
`VyaneMcpServer::new` and other embedders do not get them unless they inject
their own port. Cancel is not limited to marking metadata: like
`vyane task cancel`, it signals the detached worker's process group, and its
nested harness, after verifying their recorded identity. Anyone who can call
the server can therefore stop your detached runs. Over stdio that is the
client that started the server; `vyane mcp --http` without `--bearer-env`
lets any local process that can reach the loopback port do it, so set a
bearer token when other local users or programs are not trusted.

`vyane_dispatch` and `vyane_broadcast` take an optional `effort`; see
[Reasoning effort levels](#reasoning-effort-levels). An unsupported level for a
single named CLI harness target returns `invalid_argument` with the fixed
message `effort level is not supported by the target harness`.

## Task input and target shortcuts

`vyane dispatch` and `vyane broadcast` take the task as the `TASK` argument.
Omit it, or pass `-`, to read the task from standard input instead:

```sh
git diff | vyane dispatch --target review
cat prompt.md | vyane broadcast --targets fast,careful -
```

Standard input is read only when it is not a terminal, up to 4 MiB (the same
bound the MCP `vyane_dispatch` and `vyane_broadcast` tools apply to `task`),
and must be valid UTF-8. The text is used as read, trailing newline included;
a UTF-8 byte order mark is not stripped. Because `-` means standard input, a
literal `-` cannot be sent as the task text.
Each of these exits 2 before anything runs: standard input is a terminal (the
command does not wait for typed input), the input is empty or only whitespace,
it exceeds the limit, or it is not UTF-8. Otherwise the command reads until end
of input: if standard input is a pipe that stays open (for example one
inherited from an agent or CI runner), it waits until the pipe closes. Pass
`TASK`, or redirect standard input from an empty file, when that can happen.
With `--detach`, the submitting
process reads the task and hands it to the background worker inside the
private request envelope; the worker never reads the submitter's standard
input.

`dispatch` also accepts three spellings of an explicit `--target`. Each
resolves to exactly the selector shown, so run records, rules-manifest
matching and detached runs are the same as with `--target`:

| flags | same as |
|-------|---------|
| `--provider P --model M` (`-p P -m M`) | `--target P/M` |
| `--provider P` | `--target P/<default_model of P>`; for a CLI-harness provider without a `default_model`, `--target target:P/` (the harness's own default model); otherwise exits 2 when P has no `default_model` |
| `--provider auto` | `--target auto` |
| `--profile N` | `--target profile:N` |

`--target`, `--provider` and `--profile` are mutually exclusive, `--model`
requires `--provider`, and one of the three is required: there is no implicit
`auto`. A provider id containing `/` is refused. `-w` and `-t` are short for
`--workdir` and `--timeout` on both commands.

A `provider/model` target on a provider with an HTTP endpoint is a direct HTTP
call, as before. A provider with an empty `base_url` (what
`vyane init --detect-harnesses` writes) has no HTTP endpoint, so its
`provider/model` target runs through the one CLI harness that the configured
profiles bind to that provider, with the given model; `-p P -m M` and
`-p P` therefore keep the harness that `--profile P` uses. When no profile, or
more than one distinct harness, is bound to such a provider, the target exits 2
and asks for `--profile <name>` instead of falling back to direct HTTP. The
harness admission rules are unchanged: an explicit-only harness (`cursor-cli`,
`grok-build`, `agy`, ...) still needs `--allow-explicit-harness`, runs only as a
single foreground target, and is never used by automatic routing, failover or
broadcast. `vyane check --json` reports `has_default_model: false` for an empty
`default_model`, and `vyane check` prints it as `default_model=-`.

An empty model in human output reads `(harness default)`. When the harness
reports the model it actually used (Claude Code's result envelope naming one
model in `modelUsage`, or the `system`/`init` event in stream mode; `agy`'s
`init.model`), the run record carries it as the additive `effective_model`
field and `vyane history` shows `provider/(harness default: <model>)`. Nothing
is recorded when the CLI reports no model or several, or when the reported id
is longer than 128 characters or contains whitespace, a control character, or a Unicode format character.

`vyane roundtable` (and MCP `vyane_roundtable`) runs every turn as a direct
HTTP call, like `vyane collaborate`. A participant on a provider with an empty
`base_url` would only run through a CLI harness, so it is refused before any
turn (exit 2 on the CLI, `invalid_argument` over MCP).

## Machine-readable dispatch events

`vyane dispatch ... --events ndjson` prints one JSON event per stdout line
(start, text and reasoning deltas, tool use, usage, then one result or error),
so another program can run `vyane` as a child process and show progress live.
The schema and ordering rules are in [DISPATCH-EVENTS.md](DISPATCH-EVENTS.md).

## Loopback HTTP MCP transport

By default, `vyane mcp` serves JSON-RPC 2.0 over stdio. Pass `--http <ADDR>` to
opt into the loopback HTTP/1.1 listener on `127.0.0.1:<port>` or
`[::1]:<port>` (port `0` binds an ephemeral loopback port and prints the bound
endpoint URL on stderr):

```sh
vyane mcp --http 127.0.0.1:8765
VYANE_MCP_TOKEN="..." vyane mcp --http 127.0.0.1:8765 --bearer-env VYANE_MCP_TOKEN
```

Non-loopback bind addresses fail closed before opening a socket. Every request
must carry exactly one `Host` header whose host is `localhost`, `127.0.0.1`, or
`[::1]` (ASCII case-insensitive, optional port 1–65535); a missing or repeated
`Host` returns `400` and any other host returns `403`. Browser cross-origin
requests are rejected with `403`, request bodies above 200,000 bytes return
`413`, and `--bearer-env <ENV_NAME>` reads the required Bearer token from the
named environment variable (compared in constant time; raw tokens are never
accepted on the command line or printed in logs). Pass `--http-path <PATH>` to
override the default `/mcp` endpoint path.

## Opt-in rules manifest

`vyane dispatch`, `vyane broadcast`, and `vyane serve` accept an optional
`--rules-manifest <PATH>` flag (or `VYANE_RULES_MANIFEST` environment variable)
to load a schema-v1 declarative rules manifest and prepend matching prefix
sections to each task's system prompt. Omit both (or leave
`VYANE_RULES_MANIFEST` empty) to read nothing and keep existing behavior
unchanged. Missing, malformed, or unsafe manifests fail closed with exit code 2
before dispatching or binding a port. Pass `--rules-target <TARGET>` to select
rules for an explicit target label (otherwise `dispatch` uses the resolved
target and `broadcast`/`serve` use `default`).

```sh
vyane dispatch --target review --rules-manifest ./rules.yaml "check this diff"
vyane broadcast --targets review,fast --rules-manifest ./rules.yaml --rules-target worker "compare options"
vyane serve --addr 127.0.0.1:9721 --rules-manifest ./rules.yaml --rules-target worker
```

## Compare broadcast results

```sh
vyane broadcast --targets fast,careful --compare "Explain the tradeoffs"
vyane broadcast --targets fast,careful --compare --json "Explain the tradeoffs"
```

`--compare` computes local statistics after the normal broadcast completes.
Only successful, nonblank text results participate. The ordinary table is
followed by character and word counts, top and unique terms, pairwise vocabulary
overlap, and a speed ranking. It makes no extra model calls. This is a lexical
comparison and does not judge factual accuracy or semantic agreement.

Without the flag, JSON stays the existing array. With the flag, JSON contains
`results` (the unchanged array) and `comparison`. Each participating result keeps
its zero-based input `index`, so duplicate target names remain distinct. Fewer
than two participating results sets `comparable=false` with a `reason`; it does
not turn a failed broadcast into success. Existing exit codes still apply.

Character counts use Unicode scalar values. Words are lowercase ASCII
alphanumeric runs; top terms break frequency ties by first occurrence, while
unique terms sort by descending length then lexical order. Both term lists are
limited to ten entries. Pairwise similarity is Jaccard vocabulary overlap,
rounded to three decimals; the average uses the unrounded scored pairs. A pair
with an empty ASCII token set has `similarity=null`, including text entirely in
scripts that produce no ASCII tokens. Such pairs do not contribute to the
average. Missing or reversed recorded timestamps are excluded from speed
rankings. Comparison accepts at most 64 input targets and rejects a larger
request before dispatching any target.

## Consensus roundtable

`vyane roundtable` runs an opt-in multi-participant consensus session through
`vyane-service::RoundtableRunner` and `vyane-goal::roundtable::RoundtableSession`.
Participants are direct-HTTP `provider/model` targets; a provider with an empty
`base_url` (a CLI-harness provider) is refused before any turn:

```sh
vyane roundtable "Should we adopt this interface?" \
  --participants alpha=openai/example-model@architect \
  --participants beta=anthropic/example-model@reviewer \
  --max-rounds 2 --quorum 2 --json
```

Local offline ballots exercise the consensus runner without reading config,
opening runtime storage, or calling a model:

```sh
vyane roundtable "Release readiness" \
  --participants alpha=openai/example-model --participants beta=anthropic/example-model \
  --ballot "alpha=support:tests green" --ballot "beta=support:diff reviewed" \
  --json
```

Flags:

- `<TOPIC>`: positional prompt posed to every participant; it is never stored or
  printed in output.
- `--participants <SPEC>` (alias `--providers`, repeatable): `id=provider/model`
  or `id=provider/model@role`. Requires 2 to 8 participants with unique ids.
- `--max-rounds <N>`: rounds to allow, from `1` through `8` (default `1`).
- `--quorum <N>` (alias `--threshold`): support votes required, from `1` through
  the participant count; omit it to require every participant.
- `--ballot <SPEC>` (repeatable): local `id=stance:reason` ballots in turn order.
- `--json`: emit one `vyane-roundtable.v1` JSON document (topic omitted).

Rejected inputs exit 2 before opening runtime storage.

## Layered task decomposition

`vyane decompose` runs an opt-in layered decomposition through
`vyane-service::DecomposeRunner`:

```sh
vyane decompose "Audit and summarize the release checklist" \
  --target worker --planner planner --synthesizer reviewer \
  --max-subtasks 6 --max-layers 4 --max-concurrency 2 --json
```

Validate a caller-supplied plan and preview its dependency layers without reading
configuration, opening runtime storage, or calling a model:

```sh
vyane decompose \
  --plan-json '{"subtasks":[{"name":"a","task":"first","provider":"worker"},{"name":"b","task":"second","provider":"worker","depends_on":["a"]}]}' \
  --dry-run --json
```

Flags:

- `[TASK]`: positional task prompt; required unless `--plan-json` or `--plan-file`
  is supplied. It is never printed in output.
- `--target <TARGET>`: worker target for each subtask (a profile, `provider/model`,
  or `auto`). Required unless `--dry-run` is set.
- `--planner <TARGET>`: target that proposes the plan when no plan is supplied.
  Defaults to `--target`.
- `--synthesizer <TARGET>`: optional target for one merge step after every layer
  succeeds. Omitted means no merge step.
- `--plan-json <JSON>` / `--plan-file <PATH>`: supply a decomposition plan JSON
  document (mutually exclusive, max 1 MiB) and skip the planner step.
- `--dry-run`: validate a supplied plan and print its deterministic layer preview
  without reading config, opening runtime storage, or calling a model; requires
  `--plan-json` or `--plan-file`.
- `--no-dependency-context`: omit upstream direct-dependency outputs from
  downstream subtask prompts so each subtask receives only its own instructions
  (layer order is unchanged). Off by default, so downstream subtasks receive
  bounded direct-dependency outputs unless this flag is passed.
- `--max-subtasks <N>`: subtask cap, from `1` through `16` (default `16`).
- `--max-layers <N>`: execution layer cap, from `1` through `8` (default `8`).
- `--max-concurrency <N>`: subtasks run concurrently within one layer, from `1`
  through `8` (default `4`).
- `--json`: emit one `vyane-decompose.v1` JSON document (omits the task and
  subtask instructions).

Arguments, plan JSON, plan structure, limits, and targets are checked before
configuration is read or runtime storage is opened; rejected input exits 2. A run
that finishes with a failed subtask or merge step exits 1.

## Bounded collaboration

`vyane collaborate` runs an opt-in bounded `review`, `consensus`, or `debate`
collaboration through `vyane-service::CollaborationRunner` and
`vyane-kernel::collab::CollaborationSession`:

```sh
vyane collaborate "Evaluate this API change for backwards compatibility" \
  --pattern consensus \
  --participant openai/example-model \
  --participant anthropic/example-model \
  --max-rounds 4 --json
```

Validate arguments, limits, and configured direct HTTP participants in memory
without calling a model or opening runtime storage:

```sh
vyane collaborate "Evaluate this API change for backwards compatibility" \
  --pattern review \
  --participant openai/example-model \
  --dry-run --json
```

Each round calls every `--participant` in the order given, and each reply must
end with a `VERDICT:` line of `continue`, `consensus`, or `stopped`. Every turn
runs in a read-only sandbox.

Flags:

- `<TASK>`: positional task prompt sent to every participant; it is never
  printed in output.
- `--pattern <review|consensus|debate>`: collaboration pattern (default
  `review`). `review` converges on the first `consensus` verdict and accepts at
  least one participant; `consensus` and `debate` require at least two
  participants and converge only when every participant returns `consensus` in
  the same round. A `stopped` verdict ends the session immediately without
  calling later participants.
- `--participant <TARGET>` (repeatable, required): participant as
  `provider/model` (or `target:provider/model`), called in the order given. At
  most 4 participants are accepted; each must resolve from configuration to one
  direct HTTP target. Profile names, `auto`, harness-backed targets, unknown
  providers, and duplicate participants are rejected before any model call.
- `--max-rounds <N>`: rounds to allow, from `1` through `16` (default `4`).
- `--no-round-context`: keep every prompt to the task. When omitted, later
  rounds include bounded summaries of earlier replies.
- `--dry-run`: validate the task, limits, and participants against
  configuration and build the session in memory without calling a model or
  opening runtime storage; exits `0` on valid input.
- `--json`: emit one `vyane-collaborate.v1` JSON document (`mode` is `"dry_run"`
  or `"run"`; task and prompts are omitted).

Exit codes: `0` when the session converges (or `--dry-run` succeeds), `1` when
the session ends `stopped`, reaches the round limit, or a turn fails, `2` when
input or configuration is rejected, and `130` when cancelled by Ctrl-C.

MCP `vyane_collaborate` runs the same runner with strict arguments (`task`,
`pattern`, `participants` as 1 to 16 distinct `provider/model` targets,
`max_rounds` 1 to 16 with default 4, `round_context` default true, and
`dry_run`). Arguments and participants are validated before any model call or
storage write, every turn is read-only, and the result is an allowlisted
`vyane-collaborate.v1` payload without the task or prompts. REST
(`POST /v1/collaborate`) is not implemented. The redacted `collab.terminal`
event is available only to Rust callers through
`CollaborationRunner::with_event_log`; neither the CLI command nor the MCP
tool writes it.

## Local MCP stdio smoke

`vyane mcp-smoke` starts this binary's `mcp` subcommand on stdio and checks it
with a real MCP client. The client sends `initialize` and `tools/list`. It does
not call a tool, so it does not dispatch, broadcast, or write the run ledger.
There is no HTTP or SSE transport.

```sh
vyane mcp-smoke
vyane mcp-smoke --json --tool-limit 2 --timeout 10
```

`--timeout` is the client read timeout in seconds. The default is 10.
`--tool-limit` is how many tool names to keep after sorting them. The default
is 19, matching all 19 tools advertised by `vyane mcp`. A limit of zero or less
keeps an empty `tools` list; `tool_count` is still the number of names the
server advertised. `--json` prints one JSON object for scripts.

On success the object has `status` `"success"`, `transport` `"stdio"`,
`tool_count`, `tools`, and `elapsed_ms`. `tools` is a prefix of the sorted
names the live server advertised. `elapsed_ms` is the measured handshake time.
With `--tool-limit 2` the shape is:

```json
{
  "status": "success",
  "transport": "stdio",
  "tool_count": 19,
  "tools": [
    "vyane_broadcast",
    "vyane_check"
  ],
  "elapsed_ms": 40
}
```

`elapsed_ms` varies from run to run. Without `--json` the same result prints:

```text
MCP stdio smoke OK: 19 tool(s), 40ms
  vyane_broadcast, vyane_check
```

The second line is omitted when `tools` is empty.

On failure the object has `status` `"error"`, `transport` `"stdio"`,
`error_type` (the error's type name), and `error` (the error text). `--json`
prints that object. Otherwise the command prints
`MCP stdio smoke failed: {error_type}: {error}`. The process exits 1.

The server is given a temporary config file and a temporary `VYANE_DATA_DIR`.
The command does not open the default home data directory, a project config, or
a `--config` path passed to `mcp-smoke`. The child environment is a copy of the
parent environment. `PYTHONUNBUFFERED` defaults to `1` and `VYANE_LOG_LEVEL`
defaults to `WARNING` when those variables are unset. The child working
directory is the caller's current directory.

## Agent Client Protocol (canned stub and opt-in real backend)

`vyane acp` is a newline-delimited [Agent Client Protocol](https://agentclientprotocol.com)
agent on stdin and stdout. Without `--harness` or a real-backend environment
gate (described below), it serves the canned stub, with or without `--stub`. It answers `initialize` and keeps `session/new`
in memory. `session/prompt` then streams one canned turn, in this order:

1. a `plan` whose entries are "Receive the prompt" (`completed`), "Stream a
   canned echo turn" (`in_progress`), and "Return a stopReason" (`pending`),
   each at priority `medium`
2. four `agent_message_chunk` text frames: `Vyane ACP M1 stub agent — `,
   `this is a canned turn (no model was dispatched). `, `You said: `, and the
   prompt text
3. a demo `tool_call` named `stub.echo` (`toolCallId` `tc-stub-echo`, kind
   `other`, status `in_progress`) whose `rawInput.prompt` is the prompt text
   truncated to 200 characters, then a `tool_call_update` that marks it
   `completed` with the text `stub tool ok`

Text blocks in the prompt are concatenated, then leading and trailing
whitespace is removed. An empty prompt is echoed as `(empty prompt)`. Resource
and resource-link blocks are accepted and not opened. Image, audio, and other
blocks are rejected. The turn then returns `stopReason` `end_turn`.

`session/cancel` for that session during the turn stops it. The same prompt
returns `stopReason` `cancelled`, and frames that have not been sent yet are
omitted. Closing stdin exits 0.

This shell is separate from the service layer used by the CLI, REST, and MCP
entry points. By default (with all `VYANE_ACP_*` environment variables unset),
`initialize` advertises empty `sessionCapabilities` and
`mcpCapabilities: {http:false, sse:false}`, `session/load`, `session/resume`,
`session/fork`, and `session/set_config_option` return method-not-found, and
`session/new` accepts any JSON `mcpServers` array without dialing. Opt-in
environment gates remain off by default:

- `VYANE_ACP_PERMISSION=ask` (bounded by `VYANE_ACP_PERMISSION_TIMEOUT_MS`)
  sends `session/request_permission` before the demo tool call and fails closed
  on reject, cancel, timeout, error, or malformed replies.
- `VYANE_ACP_MCP_HTTP=1` (`true`/`yes`) advertises `mcpCapabilities.http: true`,
  validates `session/new` `mcpServers` as loopback HTTP via `AcpMcpBridge`, and
  dials them.
- `VYANE_ACP_WARM_IDLE=<positive ms>` keeps one warm child per session through
  `WarmSessionManager` (applying `Keep`, `HoldForTool`, and `Recycle`, and
  assigning a Windows `JobObject` on Windows).
- `VYANE_ACP_JOB=0` stops only the direct child on cancel instead of closing
  the job tree through `reap_orphan_descendants`.
- `VYANE_ACP_CONFIG=1` (`true`/`yes`) accepts `session/set_config_option` for
  `model`, `thought_level`, and `mode`.

Even with those opt-in gates enabled, `vyane acp` does not load Vyane
configuration, read provider credentials, dispatch a target, call a model, or
create a ledger, session store, or other state database. A global `--config`
path is left unopened. `loadSession` is false. `vyane mcp` remains the tool
server.

The real backend is a separate opt-in. It is selected by `--harness` or by
`VYANE_ACP_REAL=1` (`true`/`yes`) or `VYANE_ACP_BACKEND=service` (target from
`VYANE_ACP_TARGET`, default `auto`); `--stub` selects the canned stub
explicitly and conflicts with `--harness`. With the real backend,
`session/prompt` dispatches through the service layer and streams harness
events as `session/update` notifications, `initialize` advertises
`loadSession: true`, and `session/load` reattaches a session created in the
same process (and, with `VYANE_ACP_SESSION_STORE=1`, one found in the local
session store). `session/resume` and `session/fork` remain method-not-found.

```sh
vyane acp --harness claude-code --sandbox read-only
vyane acp --harness auto --model <model-id>
```

- `--harness <id|auto>`: one CLI harness (`claude-code`, `codex-cli`,
  `codex-app-server`, `cursor-cli`, `grok-build`, `kimi-code`, `codebuddy`,
  `opencode`, `agy`) or automatic routing. `initialize` capabilities and the
  `session/new` `configOptions` come from that harness's
  `HarnessCapabilities`, `session/set_config_option` is accepted, and each
  session keeps the harness's native session id so later turns resume it. An
  unknown name, or a harness that does not support the chosen sandbox, fails
  at startup.
- `--model <id>`: default model for new sessions.
- `--sandbox <read-only|write|full>`: ceiling for the session, default
  `read-only`. Session mode changes can narrow within it but never exceed it.
- `--permission <ask|deny|auto>`: overrides `VYANE_ACP_PERMISSION`. The real
  backend does not enforce interactive `ask` or `deny`, so it refuses to start
  unless the policy is omitted or `auto`; it projects tool events without
  asking.

Inbound lines over 1 MiB get a JSON-RPC error, read in constant memory,
without ending the stdio loop.

## Static configuration JSON

`vyane check --json` exposes the same static `ConfigCheckReport` as MCP
`vyane_check`. It uses the normal user/project or explicit `--config PATH`
layers, sibling secrets files, and managed permission ceilings. It reads
configuration locally, never probes a provider or live credential, launches a
harness, contacts the daemon, or opens runtime storage. Plain `vyane check`
keeps its existing human-readable output and local harness checks.

The successful stdout document contains `status` (`valid` or `partial`),
`scope="static_config_only"`, provider/profile counts and summaries, effective
permission ceilings, and closed issue codes with fixed messages. Configured
provider IDs and profile names are included; keep secrets out of these labels.
Paths, endpoint URLs, model names, environment-variable names, credential
values, and raw source errors are omitted. Permission summaries describe
ceilings, not execution grants. Credential presence does not prove validity.

Both valid and partial reports exit **0**: inspect `status` and `issues` to
decide readiness. Loading or diagnostic failures exit **2** and emit only
`{"error":{"code":"config_invalid","message":"vyane configuration is invalid"}}`
on stdout. Diagnostic limit failures instead use `budget_exceeded` and
`diagnostic safety limit exceeded`; invalid diagnostic inputs use
`invalid_input` and `request contains an invalid argument`. These errors have
no raw config text or paths. Clap argument errors retain the normal stderr
help/exit-2 behavior, before the JSON operation starts.

The existing diagnostic input budgets apply, including at most 256 total
provider/profile rows; a successful JSON document is capped at 256 KiB
(excluding the trailing newline). Oversized diagnostics fail rather than
returning a truncated report. Repeating the command with unchanged loaded
configuration and environment produces the same report; no retry causes an
execution. This adds a CLI consumer of existing Rust diagnostics and does not
claim full configuration-lifecycle or cross-implementation parity.

A provider with an empty or whitespace-only `base_url` (no endpoint override)
or a profile with an empty `model` is accepted when the target is a CLI
harness: the CLI then uses its own sign-in, endpoint and default model. The
stored `base_url` is not trimmed. Claude Code and the Codex CLI, including
`codex app-server`, do not inject that value, and Cursor CLI, Grok Build, and
agy do not refuse the run because of it. An `env_inject` rule that copies
`base_url` skips that same empty or whitespace-only value. A value that is
only spaces, tabs, or newlines counts. A URL that still has a host after
surrounding spaces remains an override and is left unchanged. A direct-HTTP
target on such a provider, or a `provider/model` failover leg on an empty or
whitespace-only `base_url`, is
reported as `profile_unresolvable` for that profile; the report `status` is
then `partial` and the command still exits 0. Resolving that direct-HTTP
target fails before a request is sent. The check is static: `agy`
needs an explicit model, so an `agy` profile with an empty model passes here
and fails at dispatch.

## Local coding-agent CLI detection

`vyane check --probe-harnesses` adds a probe of each named CLI harness
(`claude-code`, `codex-cli`, `cursor-cli`, `grok-build`, `agy`, `opencode`,
`kimi-code`, `codebuddy`). It looks each adapter's default program up on `PATH`
with the same rules the adapters use to launch it, and never runs it. With
`--json` the static report gains one top-level object:

```json
"harnesses": { "claude-code": { "available": true, "reason": "found" } }
```

`reason` is one of `found`, `forwarding_shim` (a Windows `.cmd`/`.bat` shim
that unwraps to a direct executable), `vendor_launcher` (a recognized Windows
vendor `.cmd` launcher unwrapped directly to its bundled runtime and entrypoint
script; enabled only for `cursor-cli`), `batch_wrapper_refused` (a Windows batch
file that cannot be unwrapped—including a vendor `.cmd` launcher encountered by
any other harness or whose installation directory cannot resolve a unique valid
runtime target—and would otherwise hand task text to `cmd.exe`), `script_wrapper_only` (Windows:
only a `.ps1`, `.js` or similar wrapper exists, which Vyane never launches),
`not_executable` (POSIX: no execute bit), `not_found`, `unsupported_platform`
or `sandbox_unavailable`. Only `found`, `forwarding_shim`, and
`vendor_launcher` are available.
Output carries no filesystem path unless `--show-paths` is also given. Without
`--probe-harnesses` the output is unchanged.

`vyane init --detect-harnesses` uses the same probe and writes one provider and
one profile per available `claude-code`, `codex-cli`, `cursor-cli`,
`grok-build` or `agy` CLI instead of the HTTP presets. Providers have an empty
`base_url` and no `api_key_env`, so no credential reference is written and the
CLI keeps its own sign-in; models are empty so each CLI uses its own default,
except `agy`, which requires an explicit model and gets a placeholder. The
default profile binds `claude-code` or `codex-cli`; `cursor-cli`, `grok-build`
and `agy` get named profiles only and stay out of automatic routing, failover
and broadcast pools. Each of those profiles carries a comment naming the opt-in
(`vyane dispatch --profile <name> --allow-explicit-harness`), `vyane check`
lists it with `target_unsupported` and a message that says the target is
explicit-only, and a plain dispatch refuses it with the same hint. `--dry-run`, `--json`, `--force` backups and atomic writes
behave as for the presets, and the JSON report adds the path-free `harnesses`
probe. When no supported CLI is usable the command exits 2 without writing.

## Static workflow plans over MCP

`vyane_workflow_plan` accepts a required nonempty `workflow_toml` string and
optional `prompt_files` (default `[]`), each containing exactly `path` and
`content`. Every declared prompt file must be supplied in memory; host files
are never consulted. Extra, missing, duplicate, noncanonical or absolute prompt
paths fail validation. Unknown fields, including `vars`, `caller_id`, `owner`,
`execution_cwd` and credentials, are rejected.

The existing source budgets apply: 1 MiB TOML, 128 prompt entries, 4 MiB per
prompt, 4,096 bytes per canonical relative path, and 16 MiB total UTF-8 source
bytes including paths. Source materialization also rejects more than 4,096
steps or 16 MiB of expanded prompt content before repeated-reference hashing or
allocation. Existing step-id, per-step list and global dependency/target/route
limits are also checked before diagnostics can repeat metadata; compiled plans
retain their existing total-content checks.
Runtime checks enforce byte limits; JSON Schema string
length hints alone do not enforce the UTF-8 byte budget.

```json
{
  "workflow_toml": "[workflow]\nname='preview'\n[[step]]\nid='one'\ntarget='unconfigured'\nprompt='Inspect {{vars.topic}}'"
}
```

The successful JSON text payload is the same `WorkflowPlan` schema v1 exported
by `workflow plan --json`: materialized DAG, unresolved targets, unrendered
templates, requested capabilities, and deterministic source/plan checksums.
It includes caller-supplied prompts, system text and workdirs, so it is **not a
redacted view**. Workdirs and requested sandboxes are represented without
granting permission or establishing execution readiness. The checksum is a
drift check, not authentication or authorization.

This tool performs bounded synchronous compilation only: no target resolution,
template rendering, daemon contact, model call, run/journal creation or separate
background task. Repeating the same sources produces the same plan. There is
no execution to retry or cancel. The MCP server retains its existing startup
configuration requirements and local scope; this tool adds no principal or
owner authority and accesses no stored workflow.

Errors use the existing successful MCP-result envelope with `status="error"`:
`invalid_argument` for invalid sources or schema, and `limit_exceeded` if the
serialized plan exceeds 1 MiB. Error messages are fixed and never include raw
parse errors or input text. An oversized plan is not truncated or executed;
reduce the sources to retrieve it through MCP. Existing tools and plan schema
remain compatible; clients enumerating tools now see one additional tool.

## Local A2A inbox

The CLI exposes the transactional message store as a same-machine durable
inbox:

```sh
vyane a2a send reviewer --from builder --kind review "ready for review" --json
vyane a2a inbox reviewer --json
vyane a2a read reviewer <message-id> --json
```

`inbox` is non-mutating. `read` requires the recipient mailbox as well as the
message id, then uses the existing fenced claim → delivered → acknowledged
state machine. It writes and flushes the full response before acknowledging;
write failure remains reclaimable, while a crash after flush can produce a
duplicate instead of message loss. Its JSON payload is therefore a pre-ack
`delivered` snapshot; exit status zero confirms the subsequent acknowledgement.
`--delay-seconds`, `--include-future`, `--include-read`,
`--limit`, `--owner` (alias `--owner-user-id`), and `--db` provide explicit
local control. The default database is the standard `messages.sqlite3` below
the Vyane data directory.

The local `send`, `inbox`, and `read` commands are not an A2A HTTP transport:
`--owner` and `--from` are supplied by the caller (a logical storage scope and a
sender label, not authenticated principal authority or identity). Do not expose
the local inbox directly as a hostile multi-user service. See
[WP-59](plan/WP-59.md) for the exact boundary.

### Authenticated HTTP A2A commands

`vyane a2a` also provides opt-in authenticated HTTP A2A subcommands backed by
`vyane-protocol::a2a_http`, separate from the local SQLite inbox:

```sh
VYANE_A2A_TOKEN="example-token" vyane a2a serve --bind 127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN
VYANE_A2A_TOKEN="example-token" vyane a2a discover --url http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --json
VYANE_A2A_TOKEN="example-token" vyane a2a http-send --http http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --id task-1 --text "summarize status" --json
VYANE_A2A_TOKEN="example-token" vyane a2a http-subscribe --http http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --id task-1 --text "summarize status" --json
VYANE_A2A_TOKEN="example-token" vyane a2a http-resubscribe --http http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --id task-1 --json
VYANE_A2A_TOKEN="example-token" vyane a2a http-get --http http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --id task-1 --json
VYANE_A2A_TOKEN="example-token" vyane a2a http-cancel --http http://127.0.0.1:9730 --bearer-env VYANE_A2A_TOKEN --id task-1 --json
```

Shared client flags (`discover`, `http-send`, `http-subscribe`, `http-resubscribe`, `http-get`, `http-cancel`):

- `--bearer-env <ENV_NAME>` (required): environment variable holding the bearer
  token. A raw `--bearer <TOKEN>` flag is discarded and rejected without echoing
  the token.
- `--allow-host <HOST>` (repeatable): exact host allowed over `https`; plain
  `http` stays restricted to loopback hosts.
- `--timeout-seconds <SECONDS>`: whole-second request timeout (default `30`; `0`
  is rejected).
- `--json`: emit machine-readable JSON (NDJSON event lines for `http-subscribe`
  and `http-resubscribe`).

Command-specific flags:

- `discover`: `--url <URL>` reads the Agent Card from `/.well-known/agent.json`
  on that origin.
- `http-send`: `--http <URL>`, `--id <ID>`, optional `--session-id <ID>`,
  optional `--text <TEXT>` (reads stdin when omitted), and optional
  `--history-length <N>`.
- `http-subscribe`: calls `tasks/sendSubscribe` with `--http <URL>`,
  `--id <ID>`, optional `--session-id <ID>`, optional `--text <TEXT>` (reads
  stdin when omitted), optional `--history-length <N>`, and pre-socket
  validated stream caps `--max-events <N>` (default `1024`),
  `--max-event-bytes <BYTES>` (default `200000`), and `--max-total-bytes <BYTES>`
  (default `4194304`); zero or out-of-range caps fail before opening a socket.
  Human output prints one terminal-sanitized line per event (`<id> <state>`,
  `<id> <state> final`, or `<id> artifact <label>`); `--json` prints one NDJSON
  object per event (`{"status":"event","type":"status",...}` or
  `{"status":"event","type":"artifact",...}`). Fails closed if the stream ends
  before a final event and exits `2` on error.
- `http-resubscribe`: calls `tasks/resubscribe` for an existing task with
  `--http <URL>` (visible alias `--url <URL>`), `--id <ID>`, and the same
  pre-socket validated stream caps (`--max-events <N>` default `1024`,
  `--max-event-bytes <BYTES>` default `200000`, `--max-total-bytes <BYTES>`
  default `4194304`; zero or over-ceiling caps fail before dialing). Shares
  `http-subscribe` human and `--json` NDJSON event output, fails closed if the
  stream ends before a final event, and exits `2` on error.
- `http-get`: `--http <URL>`, `--id <ID>`, and optional `--history-length <N>`.
- `http-cancel`: `--http <URL>` and `--id <ID>`.
- `serve`: `--bind <ADDR>` (`127.0.0.1:<port>` or `[::1]:<port>`; port `0` is
  ephemeral), `--bearer-env <ENV_NAME>` (raw `--bearer` discarded and rejected),
  optional `--name <NAME>` (default `"vyane"`), `--description <TEXT>` (default
  `"Vyane loopback A2A task endpoint"`), and `--agent-version <VERSION>`
  (default `"0.1.0"`).

A2A push delivery remains unimplemented.

## Local presence table

Same-machine sessions can check in, send a heartbeat, leave, and list who is
online. The table is one JSON file. It is not the A2A SQLite mailbox, and the
two are not stored together.

```sh
vyane presence checkin --session s1 --label one --card any-card-id --status editing
vyane presence heartbeat --session s1
vyane presence list
vyane presence leave --session s1
```

A card id is stored as an opaque string. The table keeps session metadata
only: session id, label, repo, card, a one-line status, harness name, an
optional process id, a `busy`/`idle` activity marker, and timestamps. It does
not accept prompts or tool outputs. Top-level keys and session fields that
Vyane does not know are written back unchanged.

Session hooks can report more on `checkin`, and `checkout` is an alias of
`leave`:

```sh
vyane presence checkin --session s1 --session-start --pid 4242
vyane presence checkin --session s1 --activity busy --activity-ts 1765000000
vyane presence checkout --session s1
```

`--activity ""` keeps the stored activity. An activity whose `--activity-ts`
is older than the stored one is ignored, so hooks that finish out of order do
not rewind it; a stamp later than the check-in clock is clamped to it.
`list --json` reports `activity`, `activity_ts`, and `pid`. A check-in or
heartbeat whose clock is older than the stored `last_checkin` does not
overwrite the row's metadata or move `last_checkin` backwards.

Only `--session-start` opens a new session generation; it clears the previous
pid and activity unless new ones are given. After a checkout, the session id
stays blocked for the online window (15 minutes): heartbeats and plain
check-ins are ignored even when they arrive late (they exit 0 and report
`presence unchanged`, or `written: false` with `--json`), and only a
`--session-start` check-in later than the checkout brings the session back.
Scripts that reuse a session id after a checkout therefore need
`--session-start`. A session-start hook that runs late can still revive an
ended session; hooks that capture the event time can pass it with `--now` to
avoid that. `--now` and `--activity-ts` are Unix seconds and accept
fractions. A check-in whose clock equals the current session start is
rejected as a stale generation, so hooks that pass `--now` should prefer
fractional seconds.

Locking between Vyane and any other program that writes the same file has not
been verified. Do not point two different presence implementations at one
table.

`list` prints `no online peers` only after a successful read of an empty
online window. A corrupt or unreadable table exits non-zero and does not print
that line. The file lock wait is fixed at 200 milliseconds and returns
`store_busy` instead of waiting indefinitely.

The presence file is limited to 1 MiB, including the final newline.
A change that would exceed this limit exits 1 and reports `store_full`
(`error.code` with `--json`) without replacing the existing table.
An already oversized file is still reported as `store_corrupt`.

The native harness calls the same library in-process
(`vyane_harness::native::NativePresence`). That path does not spawn a second
process and does not change Claude Code or Codex settings.

The default file is `$XDG_CONFIG_HOME/vyane/agent-presence.json`, or the
platform config directory when `XDG_CONFIG_HOME` is unset. Override it with
`--path` or `VYANE_AGENT_PRESENCE_PATH`.

## Waiting list

`vyane waiting` assembles a read-only list from stores that already exist:

```sh
vyane waiting --goal-db goals.sqlite --kernel-db kernel.sqlite
vyane waiting --goal-db goals.sqlite --kernel-db kernel.sqlite --json
vyane waiting --kernel-db kernel.sqlite --without projections
```

The three sources are pending kernel approvals (`approvals`), kernel
deliveries in the `approval_required` phase (`tasks`), and in-progress goal
projections whose next action is `decide_approval` or `manual_decision`
(`projections`). Omit `--kernel-db` to leave both kernel sources turned off.
`--without approvals|tasks|projections` turns off one source and can be
repeated. The goal database defaults to the goal file under the Vyane data
directory.

The command opens those files read-only. It does not create, migrate, or
update them. If one source is missing or cannot be read, its status is
`unavailable` and the reason names the condition (`not_found`,
`unsupported_schema`, or `read_failed`). The other sources are still printed,
so a failed read does not blank the list. JSON uses schema `waiting-list.v1`.

This is not an HTTP waiting inbox. It does not mutate a board, send a
notification, read a secret, or snooze an item.

## Wake dead-letter inspection

`vyane wake-dlq` prints a read-only view of a persisted `FileDeadLetterStore`
snapshot without writing, creating, or repairing the file:

```sh
vyane wake-dlq --path ./dead-letters.json
vyane wake-dlq --path ./dead-letters.json --limit 20 --json
vyane wake-dlq --path ./dead-letters.json --summary --json
```

Flags:

- `--path <PATH>` (required): persisted dead-letter snapshot file to inspect.
- `--limit <N>`: print at most `N` records, newest first, from `1` through `128`
  (default `50`). Cannot be combined with `--summary` (usage error, exit code
  `2`).
- `--summary`: print only aggregate counts instead of individual records: the
  stored total (`total`), `evicted_count`, per-failure-class counts
  (`transient`, `permanent`, `uncertain`), and `oldest_failed_at` /
  `newest_failed_at` (`none` in human text or `null` in JSON when empty). Never
  prints record fields, payloads, keys, or paths. Cannot be combined with
  `--limit` (exit code `2`).
- `--json`: emit `{"status":"success","total":N,"returned":N,"evicted_count":N,"records":[...]}`
  by default, `{"status":"success","total":N,"evicted_count":N,"transient":N,"permanent":N,"uncertain":N,"oldest_failed_at":TIME|null,"newest_failed_at":TIME|null}`
  with `--summary`, and `{"status":"error","error":{"code":...,"message":...}}`
  on failure.

Records are listed newest first and show `id`, `event_id`, `event_type`,
`category`, `source_label`, `sender`, `target`, `attempts`, `failure_class`,
`last_error_code`, redacted `last_error_summary`, `occurred_at`, and
`dead_lettered_at`. Envelope summaries and idempotency keys are deliberately
omitted. Human output escapes control characters. A missing (`not_found`),
symlinked/junction (`symlink`), non-regular (`not_a_file`), non-private
(`not_private`), oversized (`too_large`), wrong-schema (`schema`), malformed
(`malformed`), I/O-failed (`io`), or otherwise unloadable (`unreadable`, the
fallback for other `WakeStoreError` variants) file fails closed with exit code
`2` and a fixed error message that names neither the path nor any stored value.

## Work leases and interval schedules

`vyane task lease` and `vyane task schedule` store control metadata in a
dispatch database. The default file is `dispatch.db` under the Vyane data
directory (`VYANE_DATA_DIR`, or the platform data directory). `--db` selects
another file. These commands do not open the detached-run database
`tasks.sqlite3`.

```sh
vyane task lease claim job --holder worker-a --ttl-secs 30 --json
vyane task lease heartbeat job --holder worker-a --epoch 1 --ttl-secs 30 --json
vyane task lease handoff job --from worker-a --epoch 1 --to worker-b \
  --summary "step 3 done" --ttl-secs 60 --json
vyane task lease release job --holder worker-b --epoch 2 --json
vyane task lease expire --json

vyane task schedule add tick --interval-secs 60 --json
vyane task schedule list --json
vyane task schedule due --json
vyane task schedule trigger tick --revision 0 --json
vyane task schedule finish tick --json
```

A live lease is renewed only by its current holder. Heartbeat, handoff, and
release require that holder's current epoch, so an older claim cannot extend
or move the lease. `expire` clears leases whose expiry is at or before the
clock. `schedule add` rejects a zero or negative interval. `schedule due`
lists enabled schedules that are due and still under their concurrency limit.
`schedule trigger` counts one run and skips missed intervals. With the default
concurrency of one, the schedule is not due again until `schedule finish`.

`--now` and `--first-due` are RFC3339 timestamps. `--owner` selects a storage
scope and is not an authentication check. `--json` prints one JSON object on
success or error. A handoff summary is a short note: the store redacts
secret-like tokens and rejects key material. Do not put a prompt or a
credential in the summary. Store errors exit 2.

## Local goals

The CLI exposes an owner-scoped goal lifecycle over one SQLite source of truth:

```sh
vyane goal create --title "Ship a release" \
  --acceptance 'test-passes:cmd:cargo test --workspace' --json
vyane goal next --auto-start --json
vyane goal progress <goal-id> --stage implementation --detail "tests added" --json
vyane goal verify <goal-id> --workdir . --json
vyane goal claim <goal-id> --worker pursuer --json
vyane goal pursue <goal-id> --worker pursuer --target builder --workdir . --sandbox write --json
vyane goal continuity-next <goal-id> --json
vyane goal done <goal-id> --summary "all checks passed" --json
```

`create/get/list/next/start/claim/progress/verify/pursue/pause/resume/done/fail/cancel` share stable
JSON success/error envelopes. Every mutation updates the current query snapshot
and appends an immutable revision event in the same transaction. Queue selection
orders priority ascending, then creation time ascending. The default database is
`goals.sqlite3` below the Vyane data directory; `--db` selects another local
file. `--owner` (alias `--owner-user-id`) is a caller-selected storage scope,
not authenticated authority. Foreign and absent ids are intentionally
indistinguishable at the store boundary.

Acceptance `KIND:TARGET` values remain persisted descriptors. `goal verify`
executes only explicit local `cmd:` checks under a canonical workdir, scrubbed
environment, bounded output/time and Unix process-group cleanup, then persists
passing criteria through the existing lease-fenced mutation. The goal must be
`in_progress`; an active lease requires the matching `--worker`. It does not
auto-complete or pursue goals, invoke network/board adapters, coordinate quota
handoff, or expose a goal REST/MCP service. See [WP-60](plan/WP-60.md) and
[WP-68](plan/WP-68.md) and [WP-69](plan/WP-69.md). Each verification
attempt is retained as a private, immutable, digest-checked artifact and is
returned by `goal get --json`; it is evidence, not completion authority.

`goal pursue` is the explicit bounded outer loop: verify, dispatch one fresh
sessionless segment through the ordinary target/failover kernel, then reverify.
It requires and renews the exact active worker lease. A schema-v4 checkpoint
atomically preserves lifetime segment/failure counters, runtime/workdir identity,
and the last run and verification ids with each progress event. After pause and
database restart, an explicitly resumed goal can be claimed by a new worker and
continues from that checkpoint; stale revisions, workers and lease generations
fail closed. Only the pursuer may
complete after all criteria pass. Missing/manual criteria,
budgets, cancellation and repeated failures pause; external lifecycle changes stop. The
manual command does not auto-start a goal, resume a runtime-native session, or
perform quota/approval handoff. The resident daemon can separately opt in to the
same pursuer as described below.
The production CLI currently accepts only the `local` single-user owner so goal
and dispatch ledger authority cannot silently diverge.
See [WP-70](plan/WP-70.md), [WP-71](plan/WP-71.md),
[WP-72](plan/WP-72.md), and [WP-73](plan/WP-73.md).

`goal continuity-next` is a read-only operator projection over the exact current
goal revision, quota boundary, handoff steps, and durable approval evidence. It
returns one closed action such as queue, decide, execute, record a signal, wait,
resolve a blocked execution, or continuity complete. It never performs that
action and never invents required workdir, decision, or signal evidence. See
[WP-79](plan/WP-79.md).

The REST assembler explicitly opts into the goal read component and exposes the
same projection as `GET /v1/goals/{id}/continuity-next` on the
bearer-authenticated loopback server. That REST instance of `GoalReadService`
freezes the `local` owner at construction, observes the goal and its approval
evidence in one read transaction, and returns only an allowlisted redacted DTO. A request cannot
select an owner. The component has no goal list/get, MCP, queue, decision,
execution, signal or runner surface and cannot complete a goal. The bearer is
not a distinct principal and does not provide hostile multi-user or same-UID
isolation. This fresh continuity view is also not runtime-native session
resume. See [WP-80](plan/WP-80.md).

`GoalObservationIngress` is a separate opt-in mutation component. It freezes an
authority-supplied owner, binds a trusted non-secret watcher identity as the
signal source, and accepts only typed quota-reset or sequenced review-check
observations for an exact current quota/primary-target boundary. The one-shot
`GoalObservationRunner` bounds watcher count, concurrency, timeout and batch
size, isolates failures, and applies accepted batches in deterministic watcher
order. It has no HTTP/MCP/CLI endpoint, concrete connector, periodic loop,
approval or execution authority; it cannot complete a goal. See
[WP-81](plan/WP-81.md).

`GoalContinuityRunner` consumes that closed next-action view for a bounded goal
set. Read, queue and execute credentials are authenticated through separate
purpose policies and must resolve to one owner. Each port retains that same
opaque owner context, and assembly rejects a mismatched binding. Queue and
approved-execution ports receive only the exact goal revision, quota boundary,
step and approval fence; there is no decision port, raw dispatch input, retry or periodic loop.
The crate supplies no concrete queue/execution adapter, so assembly remains
explicit. See [WP-82](plan/WP-82.md).

## Clean local data

Preview changes with `--dry-run`. Deletion requires `--yes`. Omitting both
exits with code 2 and leaves every file in place. Targets are relative to the
Vyane data directory (`VYANE_DATA_DIR` or the platform default).

```sh
vyane clean --dry-run
vyane clean logs --yes
vyane clean tasks --dry-run
vyane clean tasks --yes
vyane clean history --yes
vyane clean feedback --yes
vyane clean all --yes
```

- `logs` is the default. It removes rotated `daemon.log` and `audit.jsonl`
  files at least 30 days old. It leaves current logs alone. Daemon and
  detached worker tracing and the audit log roll at 10 MiB and keep three
  numbered backups. Audit queries include retained generations.
- `tasks` removes known artifacts of completed local detached dispatches
  and their empty directories after 30 days. Completion metadata and every
  file must be old enough. Missing metadata, a live controller, a lease,
  unknown files, links or nested directories prevent cleanup. Task records
  remain available in SQLite.
- `history` removes the live `ledger.jsonl` and matching temporary
  `.rotate` files. `feedback` removes `feedback.jsonl` only. For compatibility,
  explicit `all` selects these two destructive targets together. Scripts that
  previously used `vyane clean --yes` to remove both must now specify `all`.

Monthly `history-archive/` files, SQLite databases, sessions, worktrees and
workflows are never targets.

## REST API

`vyane serve` exposes a JSON HTTP API with streaming (SSE) and async task
support:

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/v1/health` | health check |
| `POST` | `/v1/dispatch` | dispatch a task (synchronous, blocks until done) |
| `POST` | `/v1/dispatch/stream` | dispatch with SSE streaming (deltas as they arrive) |
| `POST` | `/v1/broadcast` | fan out to multiple targets concurrently |
| `POST` | `/v1/decompose` | validate or run an opt-in layered decomposition (`vyane-decompose.v1`) |
| `POST` | `/v1/tasks` | submit async dispatch, returns task id immediately |
| `GET` | `/v1/tasks` | list durable REST task metadata |
| `GET` | `/v1/tasks/:id` | get one task's durable status and ledger link |
| `GET` | `/v1/tasks/:id/output` | read a successful task's separate mode-0600 output artifact |
| `POST` | `/v1/tasks/:id/cancel` | cancel a running task |
| `GET` | `/v1/runs` | query the run ledger (filter by status/provider/start time) |
| `POST` | `/v1/runs/:run_id/feedback` | rate one of your runs from 1 to 5 (`201` + rating view) |
| `GET` | `/v1/feedback` | list your ratings, most recent first (`run_id`, `limit`) |
| `GET` | `/v1/outcomes` | grouped outcome statistics (`group_by`, provider/status/time filters) |
| `GET` | `/v1/sessions` | list saved sessions |
| `GET` | `/v1/sessions/:id` | inspect one saved session |
| `POST` | `/v1/approvals` | create a single-use approval ticket (`201` + one-time `consume_token`) |
| `GET` | `/v1/approvals/:id` | read an approval ticket (never returns `consume_token` or its digest) |
| `POST` | `/v1/approvals/:id/approve` | approve a pending ticket (`409` unless pending) |
| `POST` | `/v1/approvals/:id/reject` | reject a pending ticket (`409` unless pending) |
| `POST` | `/v1/approvals/:id/consume` | consume an approved ticket with `{consume_token}` (`403`/`409`/`410`) |
| `POST` | `/v1/webhooks/:source` | opt-in HMAC-SHA256 signed webhook intake (`--webhook-secret-env NAME`) |
| `GET` | `/v1/webhooks` | opt-in Bearer-protected list of accepted webhook metadata (`--webhook-secret-env NAME`) |

The `POST /v1/dispatch`, `/v1/dispatch/stream`, `/v1/tasks`, and `/v1/broadcast`
bodies take an optional `effort` (`low`, `medium`, `high`, `xhigh`, or `max`);
see [Reasoning effort levels](#reasoning-effort-levels). Any other value is a
`400` with a fixed message that does not repeat it. A single named CLI harness
target that cannot map the level is a `400` naming the harness, the level, and
the supported levels, returned before anything runs or any task row exists.

### Layered decomposition (`POST /v1/decompose`)

`POST /v1/decompose` sits behind the existing `vyane serve` bearer-token,
loopback `Host`/`Origin`/`Sec-Fetch-Site`, and 16 MiB body-limit middleware. It
mirrors MCP `vyane_decompose` with `deny_unknown_fields` across request and
plan DTOs, rejecting unknown fields, query strings, control or bidi characters,
invalid bounds, and invalid DAGs with static `400` `{ "code", "error" }`
payloads purely in memory before touching service state, opening storage, or
calling a model:

- Fields: `task` (required unless `plan` is supplied), `target` (required unless
  `dry_run` is `true`), optional `planner` (defaults to `target`), optional
  `synthesizer`, optional `plan`, optional `dry_run` (`true` requires `plan` and
  returns the `vyane-decompose.v1` layer preview with zero model calls and zero
  storage mutations), `max_subtasks` (`1..=16`, default `16`), `max_layers`
  (`1..=8`, default `8`), `max_concurrency` (`1..=8`, default `4`), and
  `dependency_context` (default `true`; `false` omits upstream direct-dependency
  outputs from downstream subtask prompts).
- Live execution delegates to `DecomposeRunner` and `ServiceDecomposeExecutor`,
  locked to `Sandbox::ReadOnly` and `OwnerContext::single_user_local()` with
  drop-triggered cancellation. Responses return allowlisted `vyane-decompose.v1`
  JSON without raw `task`, subtask instructions, host paths, workdirs,
  credentials, or raw upstream errors, and `Debug` formatting is redacted across
  all request and response DTOs.

### Signed webhook intake (opt-in)

Pass `--webhook-secret-env <NAME>` to `vyane serve` to enable signed webhook
intake. The shared secret (32–1024 bytes) is read from `NAME` at startup and is
never accepted as a CLI flag, logged, or echoed. Without this flag, neither
`/v1/webhooks/:source` nor `GET /v1/webhooks` is mounted.

Senders sign `"{timestamp}.{body}"` with HMAC-SHA256 and send
`X-Vyane-Timestamp` (Unix seconds) and `X-Vyane-Signature-256`
(`sha256=<lowercase hex>`). Intake sits outside the API Bearer layer so webhook
senders authenticate with the HMAC signature, while still requiring loopback
authority. Verification is constant-time and fail-closed: missing or malformed
headers or a wrong signature return `401`; deliveries outside the 300-second
clock-skew/replay window or replayed signatures return `403`; bodies above
1 MiB return `413`. Accepted deliveries are stored in memory as secret-free
metadata (up to 256 entries, 4096-entry replay cache) and listed via
Bearer-protected `GET /v1/webhooks`.

### Single-use approval tickets

`/v1/approvals` endpoints sit behind the API Bearer and loopback-authority
layers. `POST /v1/approvals` (`{action, subject?, ttl_secs?}`, default TTL 15
minutes, max 24 hours, in-memory capacity 256) returns the ticket plus a
one-time `consume_token`; the server retains only its SHA-256 digest and
compares digests in constant time on `POST /v1/approvals/:id/consume`. Wrong
tokens return `403`, non-matching lifecycle states return `409`, and expired
tickets return `410`.

`GET /v1/sessions/:id` returns one redacted `SessionView` for the local owner.
The body is `{ "session": ... }` and never includes the transcript, owner,
native runtime id, workdir, or secrets. `native_resume_available` stays false.
A missing session is `404` with `{"error":"session not found"}`. An invalid id,
query string, or request body is `400`. Unreadable or malformed storage is
`500` with `{"error":"session storage unavailable"}` and no storage detail.
Inspection does not migrate legacy files, create locks, or repair permissions.
Custom session stores must opt into read-only inspection. The same view is
available as the MCP tool `vyane_session_inspect`.

History accepts an inclusive start-time cutoff through
`vyane history --since 2026-01-01T12:00:00Z`, the REST query parameter
`since`, and the MCP `vyane_history` argument `since`. Supply an RFC 3339
timestamp with a timezone (`Z` or an explicit offset); percent-encode `+` as
`%2B` in a REST query. The cutoff compares `started_at` and combines with
provider/status filters before the record limit, retaining reverse append
order. Omit it to query all time. This reuses the run ledger; source filtering and automatic cost attribution remain open parity work.

An inclusive upper bound is available as `vyane history --until TIMESTAMP`,
REST `until`, and the MCP `vyane_history` argument `until`. It uses the same
timezone-required RFC 3339 format and compares `started_at` before pagination.
For example, `--since 2026-01-01T12:00:00Z --until 2026-01-01T12:00:00Z`
includes runs started at that exact instant. Either bound may be omitted;
`since` later than `until` is rejected. Both bounds combine with provider/status
filters and also apply to statistics.

The local CLI additionally accepts `--session SESSION` and repeatable
`--label KEY=VALUE` predicates over its existing `owner=local` records. For example,
`vyane history --session example-session --label purpose=example --stats --json`
counts every matching local run. Session ids, label keys and label values match
exactly and case-sensitively; repeated labels are ANDed, including repeated keys.
A session id and label key must be nonempty. Label values may be empty or contain
`=`. Predicates combine with provider/status/time bounds before a list limit;
statistics count all matches. The unfiltered list defaults and response shapes
remain unchanged. These predicates are local CLI only: REST/MCP do not accept
these arguments or expose the hidden session/label metadata.

A local CLI list with `--limit 0` returns no records (JSON: `[]`) without opening
local storage. Its filter arguments are still validated first. Positive limits,
list defaults and statistics retain their behavior; REST/MCP keep their existing
positive-limit validation. The JSONL SDK also returns no records for
`RunQuery.limit = Some(0)`, without reading the ledger; a reversed time window
is still rejected first.

Use `vyane history --stats --json`, `GET /v1/runs?stats=true`, or
`vyane_history` with `{"stats": true}` to count every matching ledger run.
The same provider, status and inclusive `since`/`until` filters apply. Statistics mode
rejects an explicit `limit`; the usual list defaults do not truncate counts.
The result contains `total`, `success`, `error`, `timeout`, `cancelled`, and
`by_provider` with the same five counts for each final provider. An
`interrupted` count (runs recorded for a lost detached worker) appears only
when it is non-zero; `total` always includes those runs. In text mode, if any
matching run was interrupted, the provider table appends an `INTERRUPTED`
column, with zero for providers that had none. A failover run
counts once, regardless of its attempt count. Missing or empty storage returns
zero counts and an empty provider map. Statistics contain no run ids, prompts,
paths, labels or raw errors. Saved costs are summarized separately below.

The overall `duration` object derives whole-run wall-clock elapsed time from
saved `started_at` and `finished_at`: `samples` counts nonnegative spans and
`invalid` counts reversed timestamps. Each valid span is truncated to whole
milliseconds; `total_ms` sums those samples and `mean_ms` averages them, rounded
to one decimal millisecond. All run statuses contribute valid timings, and the
existing filters apply before measurement. Empty or all-invalid samples return
`null` for both values (CLI text: `n/a`); a measured zero stays `0`. An aggregate
total outside `u64` is `null`, while its sample count and mean remain available.
Provider groups retain their existing counts and success rates. The separate
`by_provider_duration` map uses the same final-provider keys and the same four
duration fields for each group. Every sample covers the whole recorded run span,
including preceding failover attempts; grouping assigns that span to the final
provider. Filters are applied first, and each mean uses its own valid sample count.
All-invalid groups remain present with null measurements; no matches produce an
empty map. CLI text adds the same duration columns to its provider table.

Each count object also includes `success_rate`: successful runs as a percentage
of all matching runs, rounded to one decimal. Errors, timeouts, cancellations
and interruptions remain in the denominator. Provider groups use their own
counts, and all filters apply before computing rates. With no matching runs
the overall rate is `null` (CLI text: `n/a`); a nonempty group with no
successes has a measured rate of `0.0`.

Statistics also include a `cost` object with `known`, `unknown`, `invalid`,
`known_total_usd`, and `overflowed`. It sums only existing `cost_usd` values:
finite nonnegative amounts (including explicit zero) are known; missing values
are unknown; negative or nonfinite in-memory values are invalid. The three
counts partition the matching runs. `known_total_usd` is the partial sum of
known amounts, not an estimate of missing prices or an invoice. It is `null`
when there are no known amounts or their sum exceeds finite `f64` range; the
latter sets `overflowed=true`. JSON keeps approximate floating-point amounts
without decimal rounding, and human output labels the sum as known saved cost.

Dispatch records that `cost_usd` on the run from the optional config table
`[cost.models.<model>]`. The key is the model id, not the profile name. Rates
are USD per 1,000,000 tokens. `input_per_mtok` and `output_per_mtok` are
required; `reasoning_per_mtok` and `cache_read_per_mtok` are optional. Unknown
price fields are rejected, and each rate must be a non-negative finite number.
A later config layer replaces that model's whole entry. Reasoning tokens are a
subset of output and cached tokens are a subset of input, not extra tokens. A
subset count larger than its parent is clamped to the parent. When set,
`reasoning_per_mtok` replaces the output rate for the reasoning subset, and
`cache_read_per_mtok` replaces the input rate for the cached subset; an omitted
subset rate bills those tokens at the parent rate. When the model has a rate
and the run has usage, `cost_usd` is that rate applied to the recorded usage.
A missing rate stays empty: an omitted table or an unlisted model leaves
`cost_usd` null. It is not stored as zero and is not filled from a built-in
price list. A run with no usage stays empty as well. A configured rate with
zero usage can record `0`.

```toml
[cost.models."a-capable-anthropic-model"]
input_per_mtok = 5.0
output_per_mtok = 25.0
```

The same additive object is returned by CLI, REST and MCP statistics. Owner and
request filters apply first, and each matching run contributes once regardless
of status or attempt count. Statistics do not call a model, reprice history, or
write the ledger. A run whose rate was missing stays unknown in this sum.
Existing list responses and provider groups keep their shape; this is not
per-attempt or provider billing.
The same three stats responses also include `usage`, with `input_tokens`,
`output_tokens`, `reasoning_tokens` and `cached_input_tokens` objects. Each object
has `known` and `unknown` run counts, `total_tokens` (the sum of reported values),
and `overflowed`. Missing usage, or an absent optional detail field, increments
that field's unknown count; a reported zero is known. No observations produce
`total_tokens: null`, with `overflowed: false`; a sum above `u64::MAX` produces
`null` with `overflowed: true`. Other fields and counts remain available. Totals
use exact integer accumulation; JSON consumers must retain unsigned 64-bit
integer precision rather than coercing them to floating point.

Owner and query filters apply before these aggregates, and all matching runs
contribute regardless of status or list defaults. Each saved run contributes
once, even when it contains multiple attempts. Optional detail fields are summed
independently as recorded: they are not added to input/output totals, clamped,
inferred from output length, or treated as prices. These are known partial sums,
not a claim that every attempt or upstream charge was measured. CLI text prints
the same four summaries (`n/a` for a null total). This additive stats field does
not change list responses, authentication, existing errors, or stored records;
stats still rejects an explicit limit. Clients should tolerate additional stats
fields. This usage aggregate does not backfill previously missing usage or
rewrite prices already stored on a run.

### Run ratings and outcome statistics

Rate a run you own from 1 (worst) to 5 (best), then compare targets by how
their runs went:

```sh
vyane feedback rate 0195f0c2-0000-7000-8000-000000000000 4
vyane feedback rate --last 5 --json            # your most recently recorded run
vyane feedback rate --last 2 --source auto:tests
vyane feedback list --run 0195f0c2-0000-7000-8000-000000000000 --json
vyane history --outcomes --group-by provider,model --json
vyane history --outcomes --include-auto-ratings --since 2026-01-01T00:00:00Z
```

`--source` is `human` (the default) or `auto:<rule>`, where the rule name
matches `[a-z0-9][a-z0-9_-]{0,31}`. A rating holds no comment, prompt, or copy
of the run's provider or model. Ratings are append-only in
`<data_dir>/feedback.jsonl`; a new rating for the same run and source replaces
the previous one when read. There is no edit or delete command: rate again.
`feedback list` returns `{"items": [...], "skipped_lines": N}`, where each item
has `view_schema`, `feedback_id`, `run_id`, `rating`, `source` and
`recorded_at`. `skipped_lines` counts your own unreadable or unknown-schema
lines and lines whose owner cannot be read; a line that names another owner is
never counted. An append after a torn final line starts a new line, so the new
rating stays readable. On unix the file is created owner-only (`0600`).

A run that does not exist and a run that belongs to another owner give the same
not-found error (CLI exit 1, REST `404 {"error":"run not found"}`, MCP
`not_found`). A rating outside 1–5, an invalid source, an invalid grouping, an
unknown status, `--outcomes` with `--stats`, `--limit`, `--session` or `--label`, and `since`
later than `until` are caller errors (CLI exit 2, REST `400`, MCP
`invalid_argument`). Error messages never echo the rejected source, grouping or
status. The status filter accepts `success`, `error`, `timeout`, `cancelled`
(also spelled `canceled`) and `interrupted` on the CLI, REST and MCP alike.

`history --outcomes` groups every matching run by 1–4 distinct dimensions:
`provider`, `protocol`, `harness`, `model`, `effort`, `profile`, `status`
(default `provider,harness,model,effort`). Provider, protocol, harness and
model stay separate keys. A direct HTTP run has harness `direct`; effort and
profile come from the reserved `routing.effort` and `routing.profile` labels
and are `unknown` when a run did not record them. Each group reports the same
counts, `success_rate`, `duration`, `cost` and `usage` objects as
`history --stats`, plus `failover_count` and `failover_rate` (runs with more
than one attempt, as a one-decimal percentage), `rating_count`, and
`average_rating` (two decimals, `null` without ratings). Groups are sorted by
key. The report also carries `group_by`, `include_auto_ratings`, `total_runs`
and `feedback_skipped_lines`.

Only human ratings count by default. With `--include-auto-ratings` (REST and
MCP `include_auto_ratings=true`), a run without a human rating uses its latest
automatic rating; a human rating always wins. Ratings are joined to runs by
owner and run id, so another owner's ratings never enter your statistics.
REST `GET /v1/outcomes` and MCP `vyane_outcomes` accept `group_by` as a
comma-separated string plus `provider`, `status`, `since` and `until`; unknown
query or argument fields are rejected. The JSON matches the CLI output for the
same input.

Ratings and outcome statistics are read-only for routing: `vyane route`,
`auto` dispatch and failover never read them (ADR 0001). A feedback signal in
route scoring would be a separate, explicitly enabled feature.

### Export the run ledger

`vyane export` writes the live run ledger as CSV, JSON, or Markdown. It reads
`<data_dir>/ledger.jsonl` for the local owner (`owner` `local`) and does not
modify that file. It does not open `ledger.jsonl` when `-n 0` is requested,
and it never creates the file just to report that it is missing. It does not
read `history-archive/`. `vyane history` keeps its own output.

```sh
vyane export
vyane export --format json --hours 24 --provider openai
vyane export -f md -n 100 -o report.md
```

`--format` / `-f` is `csv` (the default), `json`, or `md`. Any other value is
a command-line error and writes nothing. `--hours` defaults to 0, which
applies no hour cutoff. A positive value keeps runs whose `started_at` is
within that many hours of the export, including a run that started exactly on
the boundary. `--provider` matches the provider id exactly; omit it, or pass
an empty value, to keep every provider. `-n` / `--limit` defaults to 1000.
Rows are newest first, and the limit applies before the report is built, so
`count` and `statistics` describe the exported rows rather than every older
match. `--output` / `-o` writes the report to that path and prints
`Exported to <path>`. Omit it to print the report on stdout. The command
refuses an output path that is the ledger file. A line that does not parse as
a run record is skipped, as it is for `vyane history`.

CSV columns are `timestamp`, `provider`, `status`, `duration_seconds`,
`task_digest`, `task_preview`, `model`, `run_id`, `input_tokens`,
`output_tokens`, and `cost_usd`. `timestamp` is that run's `started_at` in
RFC 3339 UTC. `duration_seconds` is `finished_at` minus `started_at`, in
seconds, and is empty when those timestamps are reversed. Token columns and
`cost_usd` are empty when the row did not store them; a stored zero stays
zero. Non-finite saved costs are left empty. `task_preview` is empty unless
that row stored the optional preview. New dispatches leave the preview unset,
so a default export contains the digest and not the task text. There is no
`task` column, no `source` column, and no `--source` filter: a `RunRecord`
does not store a source, and this command does not invent one.

JSON is one object with `exported_at`, `count`, `statistics`, and `entries`.
`statistics` is the same aggregate `vyane history --stats --json` would
produce for those exported rows. It is not a second pass over the rest of the
ledger and it does not estimate a missing price. Each entry uses the CSV
fields. `task_preview` is omitted when the row has none. Missing duration,
token counts, and cost are JSON `null`.

Markdown is a report titled "Vyane Report". It has a summary, a provider
table when any row was exported, a cost section when the exported rows have
saved input or output tokens or a known saved cost, and a recent-dispatch
table. That table shows at most 50 rows. A stored preview is shortened to 60
characters there; CSV and JSON keep the stored preview. The known saved cost
is labeled as such. An empty or missing ledger still produces a header-only
CSV, a JSON document with `count` 0 and `entries` `[]`, or a Markdown report
whose summary total is 0.

SSE streaming events (`POST /v1/dispatch/stream`):

```
data: {"type":"delta","text":"Here is "}

data: {"type":"tool_use","name":"Read","summary":"{\"path\":\"src/lib.rs\"}"}

data: {"type":"tool_result","name":"Read","summary":"ok","is_error":false}

data: {"type":"delta","text":"a function..."}

data: {"type":"finished","record":{...},"output":"Here is a function..."}
```

Async task lifecycle (`POST /v1/tasks` → poll `GET /v1/tasks/:id`):

```bash
# Use the exact mode-0600 token path printed by `vyane serve`. Feeding this
# header through curl config stdin keeps the bearer out of argv and the process
# environment. The token is removed after a clean shutdown.
TOKEN_FILE='<path printed by vyane serve>'
rest_auth() {
  printf 'header = "Authorization: Bearer %s"\n' "$(<"$TOKEN_FILE")"
}

# Submit
rest_auth | curl --config - -X POST http://localhost:9721/v1/tasks \
  -H 'Content-Type: application/json' \
  -d '{"task":"write tests","target":"openai/gpt-4o"}'
# → {"id":"0195...","state":"running","task_digest":"...",...}

# Poll
rest_auth | curl --config - http://localhost:9721/v1/tasks/0195...
# → {"id":"0195...","state":"succeeded","ledger_run_id":"0195...",...}

# Read the result body after success
rest_auth | curl --config - http://localhost:9721/v1/tasks/0195.../output
# → {"output":"..."}
```

Cancellation first reports the non-terminal `cancelling` state; keep polling
until the kernel records `cancelled`, `succeeded`, `failed`, `timed_out`, or
`interrupted` after process cleanup and ledger settlement. Task responses never
embed the prompt, output, or raw error; use `ledger_run_id` to correlate the
bounded task record with the run ledger.

The server rejects non-loopback bind addresses and every endpoint requires a
fresh 256-bit bearer capability published to the private `serve.token` path
printed at startup (mode `0600` inside a mode-`0700` data directory on Unix).
It also rejects non-loopback `Host`/`Origin` values and
cross-site browser requests. Run and session responses use allowlisted public
views rather than serializing internal storage records. This blocks remote
browser rebinding and other unauthenticated callers, but malicious code running
under the same OS identity can read the token; this remains a local single-user
control surface, not a hostile same-UID or multi-user boundary. On non-Unix
systems, keep `VYANE_DATA_DIR` under a platform-managed user-private directory;
Vyane does not replace the platform ACL on a caller-selected shared directory.

## Resident workflow daemon

The local-only workflow daemon is a separate control surface from `vyane serve`.
It keeps an admitted workflow running after the submitting CLI exits:

```sh
vyane daemon start                         # detached, waits for readiness
vyane daemon start --goal-auto-pursue \
  --goal-target builder --goal-workdir . --goal-sandbox write
vyane daemon status --json
vyane workflow submit workflow.toml --var env=dev
vyane workflow status <uuidv7> --json
vyane workflow cancel <uuidv7>
vyane daemon stop
```

`daemon run` keeps the same supervisor in the foreground. The listener accepts
only loopback addresses, and every endpoint — including `/health` — requires a
per-start 256-bit bearer token stored separately from the owner-only daemon
descriptor. The control API is `POST /v1/workflows`, `GET /v1/workflows/:id`,
and `POST /v1/workflows/:id/cancel`. On Linux it also exposes
`POST /v1/agent-runs`, `GET /v1/agent-runs/:id`,
`GET /v1/agent-runs/:id/output`, and `POST /v1/agent-runs/:id/cancel` for the
fresh/sessionless Process and Native lanes described in
[WP-61](plan/WP-61.md) and [WP-66](plan/WP-66.md). There is no
permissive CORS layer. This
protects against accidental browser and cross-process access, but is not a
sandbox against hostile code running as the same OS user.

The client authenticates the exact recorded daemon before reading local
workflow sources. It sends the workflow TOML plus every declared `prompt_file`
as an in-memory source bundle; the daemon never resolves those source paths on
its own filesystem. The semantic limits are 1 MiB for the TOML, 4 MiB per
prompt, 16 MiB total, 128 prompt entries, and 4,096 bytes per bundle path.
Variables are limited to 128 entries, 256 bytes per key, 1 MiB per value, and
4 MiB total. The canonical submission working directory is also carried in the
request (maximum 4,096 bytes): a missing or relative step `workdir` is resolved
from it, while an absolute step `workdir` is preserved.

The client generates a canonical UUIDv7 by default and prints it to stderr
before the request is sent. `--id <uuidv7>` reuses an id for reconciliation or
an idempotent retry: the same daemon workflow scope, normalized source, working
directory, and variables returns the existing task; any mismatch is a conflict
and never replays the earlier payload. The task id and workflow journal id are
identical. On daemon restart, abandoned daemon-owned rows are cleaned by exact
controller identity and marked `interrupted`; they are not automatically
resumed or replayed. Foreground `workflow resume` remains an explicit,
journal-oriented command.

Goal pursuit is disabled by default. `--goal-auto-pursue` requires one explicit
target and canonical workdir; sandbox and verifier/segment/invocation limits
remain bounded flags. The daemon handles one `local` goal at a time, first
adopting eligible `in_progress` work and then atomically claiming the next
queued goal. A daemon replacement can continue its still-live stable-worker
lease and WP-71 checkpoint; an expired lease is reclaimed through the normal
generation fence. Semantic pauses, terminal goals, and goals under another
live worker are never auto-resumed or stolen. Shutdown cancels the fresh
runtime effect while leaving a running checkpoint, rather than recording a
false business pause. This adds no goal HTTP API, quota/approval handoff,
runtime-native session resume, remote owner, or parallel goal scheduler.
Separately, `daemon::tick_due_schedules` provides an internal revision-guarded
hook for advancing due `SqliteDispatchStore` interval schedules while respecting
`max_concurrency`; the default daemon loop does not invoke it yet.

## Managed agy dispatch

An operator can start `vyane dispatch` or `vyane serve` with
`VYANE_ROUTING_POLICY` set to the absolute path of a local JSON file. Keep
the file and process environment outside request and project control. A
launcher that expects an agy route should also pass `--routing-policy PATH`
to dispatch. This assertion must match the process setting and requires the
resolved target to be agy. Never forward a caller-supplied policy argument.
An embedded service constructed with explicit storage paths uses
`with_routing_policy` to pin the same setting.

A synthetic v1 policy might allow one combination.

```json
{
  "version": 1,
  "rules": [
    {"harness": "agy", "model": "sample-high", "effort": "high", "task_class": "light"}
  ]
}
```

The file is limited to 1 MiB. Missing, malformed, unknown-version and
nonmatching policies deny managed dispatch. Every rule has the four fields
shown. Matching is exact and case-sensitive. Existing trusted profile grants,
model locks, sandbox ceilings and explicit harness requirements still apply.
Automatic routing and broadcast exclude agy. Managed runs cannot detach or
use fallback targets. A managed attempt never retries, including after
timeout or cancellation.

For that example use `--profile NAME --task-class light` with either
`--model sample-high` or `--model sample --effort high`. Explicit effort must agree
with any suffix. A duplicate suffix or missing level fails admission.
`--task-class general|light` defaults to general. Light describes the work
and is incompatible with review or critical metadata (including profile
names, stages and role labels). It grants no harness access. Without the
process setting, ordinary calls retain their behavior and requests for a
managed agy route fail closed.

The same optional `task_class` field applies to authenticated
`POST /v1/dispatch`, `POST /v1/dispatch/stream` and `POST /v1/tasks`. The
server checks admission before streaming or queuing and checks again on
execution. Clients cannot supply a policy path or grant explicit access.
Policy refusal returns HTTP 400 or CLI exit 2 with `managed routing denied`.
Malformed request bodies can return 422. These failures are permanent.
The existing SSE unsupported response and async task format are unchanged.

Managed CLI JSON, terminal result events and synchronous REST results add a
`routing` object with `requested_model`, `requested_effort`, `actual_model`
and `actual_effort`. The request keeps the supplied model spelling and resolved
effort. Only structured stdout `init.model` supplies observed identity and
its suffix supplies observed effort. Missing observations remain null.
A conflicting model or effort fails the run before successful persistence.
No output text, labels or requested defaults serve as execution evidence.

## Reasoning effort levels

A profile's `[profiles.<name>.params] effort` (and a route's effort) is one
of `low`, `medium`, `high`, `xhigh`, or `max`. Each coding-CLI harness maps
only the levels its CLI accepts:

| Harness | Levels | Passed as |
| --- | --- | --- |
| `claude-code` | low, medium, high, xhigh, max | `--effort <level>` |
| `codex-cli`, `codex-app-server` | low, medium, high, xhigh | `-c model_reasoning_effort="<level>"` |
| `grok-build` | low, medium, high, xhigh, max | `--reasoning-effort <level>` |
| `agy` | low, medium, high | `--effort <level>` |
| `cursor-cli`, `kimi-code`, `codebuddy`, `opencode` | none | not passed |

Rules, applied before anything is spawned:

- A harness that maps no effort ignores the level. The run continues
  without it and a warning naming the harness and the level is printed to
  stderr. Remove `effort` from the profile to silence it. The warning goes
  to the stderr of the process that runs the dispatch (`vyane serve`,
  `vyane mcp`, or a detached worker's `task.log`); REST and MCP clients do
  not receive it.
- A level outside a harness's list (for example `max` on `codex-cli`, or
  `xhigh` on `agy`) is refused. The error names the harness, the requested
  level, and the supported levels. Pick a supported level or remove
  `effort` from the profile.
- In a failover chain, a fallback refused this way is skipped with a
  warning on stderr, so the chain may have fewer legs than configured.
  Only a refused primary fails the dispatch.
- The selected model may still accept fewer levels than its CLI; that
  refusal comes from the CLI at run time.

Direct HTTP targets have no harness and keep the level. OpenAI-style
endpoints document no `max`, so `max` is sent there as `xhigh`. Anthropic
extended thinking uses a thinking budget: `low` 1024, `medium` 4096,
`high` 8192 and `xhigh` 16384 tokens, and `max` takes the largest budget
below the request's `max_output_tokens` (at most 32768). Gemini uses the same
fixed budgets, with `max` at 24576.

### Per-request effort

`vyane dispatch --effort <LEVEL>` and `vyane broadcast --effort <LEVEL>` (MCP
and REST `effort`) set the level for one request. It replaces the profile's
`effort` on every leg of the chain, and for `--target auto` it becomes the route
effort (recorded as `routing.effort`). Without it, nothing changes.

- A non-`auto` target that resolves to exactly one CLI harness target is
  checked before anything is spawned. If that harness maps no effort, or maps
  effort but not this level, the request is refused: the CLI exits 2, REST
  returns `400`, and MCP returns `invalid_argument`. Unlike a profile effort,
  an explicit level is never silently dropped on a single target. The message
  names the supported levels and tells you to choose one for this request (or
  to send it without a level when the harness maps none); a level that came
  from profile params keeps the "remove `effort` from the profile params"
  remedy. A failover primary refused by kernel admission (next item) still uses
  the profile wording.
- `auto` routes, failover chains, and every broadcast target are not checked up
  front; the rules above apply to each leg. A leg whose harness maps no effort
  drops the level with a warning, a primary outside its harness's levels fails
  the dispatch (for broadcast, only that target's item), and such a fallback is
  skipped.
- Direct HTTP targets accept every level, mapped as described above.
- `--detach` passes the level to the worker, which applies it before comparing
  the parent's target snapshot.
- Every run record (and so `dispatch --json`, `history --json` and the ledger)
  carries the reserved label `routing.applied_effort`: the level the leg that
  produced the outcome actually ran with, whether it came from the request or
  from profile params. It is absent when no level applied, including when
  admission dropped the level for a harness that maps no effort. For `auto`,
  `routing.effort` stays the route's decision.

```sh
vyane dispatch --target review --effort high "fix the parser"
vyane broadcast --targets review,second --effort medium "summarize"
```

## Codex CLI fast mode

For a single explicitly selected foreground `codex-cli` target, use
`vyane dispatch --profile review --fast false "review the parser"` to pass
`--disable fast_mode` to Codex before `exec` (also on native resume).
Omit `--fast` to send no fast-mode option. The override applies only to this
invocation and requires a Codex CLI that understands the feature.

`--fast true`, other harnesses, direct HTTP, auto-routing, failover chains
and `--detach` are not supported with this option and exit 2 before dispatch.
The existing selector and sandbox rules still apply.

## Smart routing

`vyane route "task text"` previews a decision. `vyane dispatch --target auto`
executes the same decision and records the selected profile/provider/model,
tier, effort, score, intent, and tag on the ledger record. The router scores task complexity from structural signals
(changed files, dependency edges, retry count, prompt length, inferred
tags) and maps to an economy / mainline / frontier tier, then resolves
a preference based on profile `tier` and `tags` metadata:

```
vyane route "write an ADR for the system architecture" --changed-files 20
vyane route "simple task" --tier frontier
vyane dispatch "fix the parser" --target auto
vyane dispatch "review auth" --target auto --no-frontier
vyane route "fix the parser" --quota-snapshot ./quota-snapshot.json
```

`vyane route` and `vyane dispatch --target auto` read a local JSON file with
`schema_version` 1 and per-provider weekly subscription windows. When
`--quota-snapshot` is omitted, that file is
`$XDG_STATE_HOME/aios/quota-snapshot.json`, or
`~/.local/state/aios/quota-snapshot.json` when `XDG_STATE_HOME` is unset or
empty. `--quota-snapshot PATH` reads that path instead. Vyane does not
contact a provider to fill it. When the snapshot shows one subscription
running hot and another with more room, those commands leave the busy
profile out of consideration. A missing or unreadable file leaves the route
unchanged. A stale file, a schema other than 1, a probe status other than
`ok`, and an invalidation do too. While a subscription remains eligible, a
profile with no weekly window is left out, and when every known subscription
is hot only the least-hot profile stays. Provider ids `claude`, `codex`, and
`grok-build` also match snapshot providers `anthropic`, `openai-codex`, and
`xai-oauth` when the profile id has no subscription group of its own.
`dispatch` to a named target does not open the file.

`vyane quota-snapshot` prints a read-only view of that file. Pass a path to
read a chosen file instead of the default:

```sh
vyane quota-snapshot
vyane quota-snapshot ./quota-snapshot.json
```

Stdout is one JSON document, schema `quota-snapshot-read.v1`. `state` is
`fresh`, `stale`, or `missing`. A fresh snapshot has an empty `reasons` list
and includes the file's JSON object. The other reasons are `file_missing`,
`unreadable`, `schema_mismatch`, `never_succeeded`, `future_timestamp`,
`too_old`, `probe_failed`, and `invalidated`. The fresh window is 45 minutes,
and a `generated_at_ms` more than 60 seconds ahead is `future_timestamp`.
Only a regular file of at most 1 MiB is read. The command leaves the file
unchanged and leaves automatic routing unchanged: a stale or unreadable
snapshot stays visible in this view, while `vyane route` keeps the unfiltered
route.

Routing hints can also be supplied as `routing.stage`, `routing.tier`,
`routing.tags`, `routing.candidates`, and `routing.allow_frontier` labels.
Decision fields such as `routing.provider` and `routing.effort` are reserved so
callers cannot forge audit metadata. A literal profile named `auto` remains
addressable as `profile:auto`; `target:<provider>/<model>` explicitly selects a
provider/model pair when a provider id begins with the reserved `profile:`
prefix. Workflow steps may use a
deferred auto target after prompt rendering:

```toml
[[step]]
id = "review"
target = "auto"
prompt = "Review {{steps.implement.output}}"
[step.route]
stage = "review"
tags = ["security"]
allow_frontier = false
effort = "high"
```

`[step.route].effort` is a closed typed value (`low`, `medium`, `high`, `xhigh`,
or `max`) available only on a deferred single target. Route hints on an explicit
target or `fan_out` fail before dispatch instead of being ignored. Effective
effort precedence is workflow explicit effort, then the selected profile's
configured effort, then the decision tier default. The resulting canonical
`routing.effort` is applied to every failover leg and frozen for recorded,
detached, daemon-idempotent, and journal-resume execution. Invalid values are
rejected without echoing their input, and an ordinary `effort` label cannot
forge the reserved decision field. See [WP-46](plan/WP-46.md).

`WorkflowPlan` schema v1 is now the bounded, strict, filesystem-independent
execution payload shared by compile, prepare, run, and resume. It freezes the
materialized DAG, typed targets and route hints, lossless timeouts, requested
capability summary, source claim, and a canonical plan checksum. The payload is
not a safe public view, and its checksum is not authentication, provenance, or
execution authority. Plan-only continuation fails closed unless the journal has
the exact checksum; only the source-bearing compatibility API may migrate an
older journal after validating the exact source hash. See
[WP-54](plan/WP-54.md).

[WP-58](plan/WP-58.md) adds explicit exact-plan replay/fork. It reads a
terminal source journal, creates a new UUIDv7 journal, reuses only the
dependency-closed, journal-recorded all-success prefix, and executes the
remaining suffix live.

Only one engine execution may own a workflow run ID at a time. Another
`workflow resume` on that ID returns "workflow run is already executing"
without rewriting the journal or starting any steps. The local journal
directory must support advisory file locks. The empty lock sidecar is kept in
place; do not delete it while a runner may be live. The lock is released when
its owning execution exits, but it neither proves a child process is gone nor
replays work after a crash. Resume remains explicit and preserves recorded
successful steps.

The lock covers active execution by binaries that implement it; it does not
reserve a prepared journal before execution starts. Drain older workflow
runners before upgrading. Replay reads a terminal source snapshot without
locking it and locks only its new run ID.
The source remains unchanged; daemon restart still never implies replay.

Inspect a workflow before execution with `vyane workflow plan workflow.toml`.
The default output lists steps, dependencies, unresolved target names, requested
sandbox levels and the plan digest. Add `--json` to export the existing schema v1
payload, including prompt text, system instructions and workdirs; it is not a
sanitized public view. Planning reads the workflow and declared prompt files,
but does not load runtime configuration, resolve targets, render templates,
call models or create a journal. Requested capabilities do not authorize
execution or establish runtime readiness.

### Worktree isolation for write steps

By default every target of a step runs in the same workdir, so a write-capable
`fan_out` lets agents overwrite each other. A step can opt into one git
worktree per target:

```toml
[[step]]
id = "impl"
fan_out = ["claude", "codex"]
sandbox = "write"
isolation = "worktree"   # "none" (default) or "worktree"
isolation_base = "HEAD"  # optional commit-ish; default HEAD
prompt = "Implement the change"
```

Before dispatch, each target gets a worktree at
`<data_dir>/worktrees/<run-id>/<step-order>-<target-index>-<attempt>` on a new
branch `vyane/wt/<run-id>/<step-order>-<target-index>-<attempt>`. The base is
resolved once per step, so every target starts from the same commit. A step
`workdir` inside the repository maps to the same subdirectory of the worktree.
The worktree is recorded in the journal as `active` before the target runs.

After the target finishes, fails, times out or is cancelled, the worktree is
settled:

- no uncommitted, untracked or ignored files, and both `HEAD` and the branch
  still at the base commit → the worktree is removed (`git worktree remove`
  without `--force`) and the branch is deleted only if it still points at the
  base commit;
- otherwise it is kept with its branch: `dirty` for files, `committed` for new
  commits (including commits made on a detached `HEAD` that only the
  worktree's `HEAD` reflog still reaches), `unknown_state` when any check
  fails;
- a removal that does not finish is reported as `cleanup_failed`.

When in doubt the worktree is kept; no check failure leads to a removal.
Settlement runs every check against the git directory recorded when the
worktree was created and keeps the tree (`unknown_state`) if its `.git` file
was changed. It never runs git inside a nested repository: a worktree whose
index holds a submodule (gitlink) is kept as `unknown_state`, and so is one
whose branch was turned into a symbolic ref; the branch is deleted with
`--no-deref`, never through a link to another branch. If preparing a
new worktree fails after `git worktree add` (for example the step `workdir`
is a file or a symlink at the base commit), the worktree and branch are
removed again; if that removal fails too, the entry is recorded as
`cleanup_failed`.
`vyane workflow run`, `resume` and `replay` print one line per isolated target,
for example `impl/claude: worktree kept: vyane/wt/<run>/0-0-0 <path> (base
1a2b3c4 → head 5d6e7f8, committed)`; `--json` carries the same data in the
journal step's `worktrees` array. A resumed run never removes a worktree left
`active` by a crash: it becomes `kept` (`unknown_state`) and the retry uses the
next attempt number and a new path. The same applies when a run stops on an
internal error, such as a failed journal write, while isolated steps are still
running: their worktrees are not settled and stay `active` until `resume`. If
the journal write that records new worktrees fails, they are settled before
the error is returned, since nothing ran in them. Merging, pushing and deleting kept
worktrees stay manual (`git worktree list`, `git worktree remove`,
`git branch -D`).

Git runs with `GIT_*` variables removed, repository hooks disabled
(`core.hooksPath=/dev/null`) and `core.fsmonitor=false`. Worktree paths are
checked to stay below `<data_dir>/worktrees`.

`isolation = "worktree"` with a read-only sandbox, an unknown `isolation`
value, `isolation_base` without worktree isolation, and an empty, oversized
(more than 256 bytes), option-like (`-…`) or control-character base are
rejected before any journal is created. Plans without isolation keep their
bytes and digest. `vyane workflow plan` shows `isolation=worktree` on such
steps. The resident daemon does not isolate: `vyane workflow submit`, the
daemon workflow API and MCP `vyane_workflow_submit` reject an isolation request
with `isolation_unsupported` before creating a task. Isolation is foreground
only, opt-in, and not available for `dispatch`, `broadcast` or AgentRuns;
Windows is not supported.

This closes the repository-local shared typed-plan prerequisite and CLI static
plan inspection/export plus MCP source-to-plan compilation, not workflow parity.
Dynamic control flow, nested
workflows, shared budgets, a compatibility frontend, changed-plan call matching,
plan import and REST plan transport, sanitized cross-implementation fixtures,
and a production-complete model-tier policy remain open.

The frontier guard is fail-closed across the selected profile and its failover
chain. Detached auto-routed jobs send a secret-free target snapshot once over a
private worker stdin pipe and refuse to start if config changes would make the
worker execute a different provider/model/protocol/harness/parameter chain.
The snapshot is not persisted. Endpoint URLs, provider-specific extra values,
and harness env-injection values are represented only by safe digests/shape
metadata; raw credentials are never copied.

## Solution-review workflow

`vyane review` runs a three-step solution-review workflow on the existing
workflow engine: implement → fan-out review → synthesize. It is not yet the
original system's structured git diff/PR review, finding-artifact, verifier,
and publication pipeline.

```
vyane review 'implement a sorting function' \
  --implementer sonnet \
  --reviewers opus,gpt \
  --synthesizer opus
```
