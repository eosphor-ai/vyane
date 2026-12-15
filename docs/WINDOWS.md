# Windows build and test gate

Use stable Rust with the `x86_64-pc-windows-msvc` host, Visual Studio 2022
Build Tools (Desktop development with C++), and a Windows SDK. From PowerShell
in the checkout root:

```powershell
. ./scripts/windows-msvc.ps1
rustc -vV
cargo -V
cargo build --workspace --locked
```

The script discovers the installed tools with `vswhere`, enters the x64 VS
developer environment (including SDK libraries), and explicitly selects MSVC
`link.exe` for Cargo. It changes only the current process environment, never
the system PATH. Git's `usr/bin/link.exe` is GNU's file-link utility and cannot
link MSVC objects. Setting just a linker path without SDK/library discovery is
not sufficient. Missing prerequisites are reported; the script installs nothing.

The compilation and test gate does not imply full Windows feature support.
POSIX process groups, `waitid`, Linux pinned workdirs, and the bubblewrap
native sandbox are still absent. Windows does implement Job Object containment,
orphan-descendant reaping on job close, birth-fingerprint daemon termination,
loopback datagram daemon stop, sibling-lock ledger/audit concurrency, and
`securefile` privacy checks. `vyane_harness::sandbox::detect_sandbox_capabilities`
(and the path-free `vyane_service::sandbox_capability_report` /
`VyaneService::self_check` view) reports `SandboxBackend::WindowsJobObject`
(`process_tree: true`, `filesystem: false`, `network: false`): those controls
are process-tree containment, not an OS sandbox. See the boundary below.

## Offline checks and platform coverage

After initializing MSVC, run the normal contributor checks:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --no-fail-fast --locked
```

CI isolates `TEMP`, `TMP`, `TMPDIR`, user configuration directories and
`VYANE_DATA_DIR` beneath a dedicated runner temporary root. For local tests,
set those variables to disposable directories too, while preserving
`CARGO_HOME` and `RUSTUP_HOME` so the installed compiler remains discoverable.
The portable native CLI fixture compiles a std-only Rust executable with the
installed `rustc`; it needs no vendor CLI, account or shell script.

Windows CI runs the workspace without `vyane-cli`, then runs that package with
`--test-threads=1`. CLI fixtures launch real binaries; overlapping those
processes can exhaust Windows memory commitment on large hosts. Use the same
two invocations if a local full-suite run reports OS error 1455 or
`STATUS_COMMITMENT_LIMIT`. Every applicable test still runs.
Under compiler memory pressure, set `$env:CARGO_BUILD_JOBS = '1'` in the
current shell to reduce peak build memory without changing system settings.

```powershell
cargo test --workspace --exclude vyane-cli --no-fail-fast --locked
if ($LASTEXITCODE -ne 0) { throw 'Workspace tests failed' }
cargo test -p vyane-cli --no-fail-fast --locked -- --test-threads=1
if ($LASTEXITCODE -ne 0) { throw 'CLI tests failed' }
```

Windows runs the applicable SQLite, JSONL, session, routing, direct HTTP, and
CLI contracts. The platform split in source is:

- `pin_workspace_directory` holds the local directory chain open. Clones of
  `PinnedWorkspace` share the handles until the last clone is dropped.
  `WorkdirIdentity::try_from(&pin)` rechecks the chain and records the volume
  serial and file ID, refusing IDs wider than 64 bits. This is audit evidence,
  not a write grant: `PinnedWorkdir::open` and `from_open_file` still return
  `Unsupported` on Windows.
- `cmd:` goal criteria and satisfied `cmd:` evidence re-runs execute on Windows.
  `vyane-goal` (`AcceptanceVerifier` / `verify_command`) calls
  `vyane_core::proc::popen_contained`, which creates the child suspended in a
  new process group, assigns a `JobObject` with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and resumes it. Satisfied `cmd:`
  evidence re-runs also use that contained launcher before the SQLite
  `IMMEDIATE` write lock and reject a working directory that is not the
  caller's pinned workdir. Cancel and timeout call `kill_process_tree`
  (`TerminateJobObject` while the job handle is open). Success and failure can
  mark the criterion satisfied or unsatisfied. Hosts that are neither Unix nor
  Windows, and Unix variants without `waitid` `WNOWAIT`, still return
  inconclusive and do not mark the criterion satisfied. Several pursuit and
  detach acceptance tests remain `cfg(unix)` and do not certify those Unix
  lifecycle cases on Windows.
- Harness children take the same kind of job from
  `vyane-harness` `spawn_with_job` / `attach_child_to_job` (including
  `ResidentChild::spawn` and `ResidentChild::spawn_with_sandbox` used for
  resident children such as `CodexAppServerHarness`, wired via explicit
  `AssemblerFactory::make_codex_app_server`). `CodexAppServerHarness::with_sandbox_wrap`
  opts into `ResidentChild::spawn_with_sandbox` and folds the sandbox policy
  into the launch fingerprint; an enabled policy fails closed before spawn on
  Windows with a sanitized error (no argument text or environment values).
  After the direct child exits,
  `cleanup_residual_job` polls `JobObject::active_processes` and can call
  `TerminateJobObject`. This is tree containment for that spawn. It is not a
  Linux pid-namespace, bubblewrap, Landlock, or Seatbelt sandbox.
- Lifecycle-controlled harness runs (a `HarnessLifecycleReporter` is set, as
  for `vyane dispatch --detach` and daemon workflow harness steps) use a
  Windows start gate instead of the Unix shell sentinel. The leader is created
  with `CREATE_SUSPENDED | CREATE_NEW_PROCESS_GROUP` and its final
  environment, with null stdin (or piped stdin when the harness delivers its
  prompt on stdin), and is assigned to its kill-on-close
  `JobObject` while suspended, so every process the leader or its
  descendants create directly (`CreateProcess` and the APIs built on it)
  starts inside the job. Processes started on their behalf by another
  process are not: a process launched through WMI (`Win32_Process.Create`),
  the Task Scheduler, a service, or an out-of-process COM server is a child
  of that broker, is outside the job, and survives cancellation and the
  worker's death. The job is containment for the ordinary process tree, not
  a sandbox.
  `Started { pid, pgid: pid }` is then reported synchronously; the detached
  worker records the leader's `windows:<boot id>:<creation FILETIME>` birth
  fingerprint in its private `harness-controller.json`. Only after that
  succeeds, and cancellation, the deadline and any `HarnessSpawnAuthority` are
  rechecked, is the leader resumed (`vyane_core::proc::resume_suspended_process`,
  `NtResumeProcess`). A failed `Started` report, a missing job, or a refused
  release terminates the still-suspended job and reaps the leader before it
  has executed any of its own code. One window remains: the leader is
  created suspended and assigned to the job by a second call, so a worker
  that is hard-killed (or loses power) between those two calls leaves a
  suspended leader outside any job. It never runs its own code, but nothing
  records or reaps it; it stays until it is terminated by hand or the host
  restarts. Creating the leader directly inside the job
  (`PROC_THREAD_ATTRIBUTE_JOB_LIST`) would close the window, but
  `std::process::Command` exposes no stable way to pass that attribute at
  the supported Rust version, and replacing the spawn with a hand-written
  `CreateProcessW` is not done here. Differences from Unix: there is no
  persistent sentinel, so the recorded identity is the real CLI leader (or the
  program a `.cmd` shim resolves to); the leader may exit while descendants
  remain in the job, which the worker then terminates. A separate
  `vyane task cancel` therefore never signals descendants itself. It can
  terminate the recorded leader and the worker, each by exact birth
  fingerprint, and the worker's Job Object ends every remaining descendant
  when the worker exits or is terminated. Daemon workflow harness steps take
  the same gate; their crash-recovery sidecar cleanup only observes on
  Windows (`signal_group` delivers nothing there) and relies on the daemon's
  own Job Objects, and it is not covered by a Windows test.
- Orphan-descendant classification and reaping live in `vyane_core::proc`
  (`classify_orphan_descendants`, `reap_orphan_descendants`,
  `OrphanReapPolicy`, `VYANE_ACP_JOB`). Closing a kill-on-close `JobObject`
  reaps remaining descendants after the direct child exits unless
  `VYANE_ACP_JOB=0` opts into stopping only the direct child.
- `vyane task cancel` terminates a Windows worker recorded in the durable
  SQLite store. The record is first checked with `verify_controller_identity`
  (the recorded birth fingerprint); a mismatched fingerprint is refused, the
  row becomes `interrupted` (`control_unavailable`), the command exits
  nonzero, and no process is terminated. After a match the canceller writes
  `cancelling`. Windows has no SIGTERM, so the detached worker polls its own
  durable row (`watch_durable_cancel_request`) and cancels its dispatch when
  it reads `cancelling` under its executor epoch; it then settles `cancelled`
  and exits. If the worker has not exited after the grace period, or the row
  was already terminal while the worker still runs, the canceller re-verifies
  the identity and calls `signal_verified_controller`, which on Windows is
  `kill_exact_process_by_fingerprint` on the recorded pid. Descendants are
  never killed by numeric pid: harness children live in a kill-on-close
  `JobObject` owned by the worker, so they end when it does. A detached CLI
  harness run (see the start gate above) adds the harness sidecar: escalation
  terminates the recorded leader only when its birth fingerprint still
  matches, and a worker that died or was terminated has already taken the
  harness tree with it. After a worker crash, `task cancel` clears a sidecar
  whose leader is gone and records `worker_lost` (plus the one `interrupted`
  run record described in the CLI guide); a sidecar whose pid now belongs to
  a process with another creation time is refused (nonzero exit, nothing
  terminated, the row stays controllable). This holds after a reboot too:
  the boot id in the fingerprint differs, so a reused pid never matches.
  Such a sidecar is never signalled, and the row stays `running`
  (`task status` and `task list` keep it, `task cancel` exits nonzero) until
  the unrelated process holding that pid exits; the next read or cancel then
  settles it `worker_lost`. That is safe by design: nothing is terminated on
  a pid Vyane cannot prove it started, although a dead worker (kill-on-close)
  or a changed boot id already proves the original harness tree is gone. A legacy status file is
  checked with `verify_identity` (start time, not a birth fingerprint) and is
  not terminated on Windows: off Unix, `signal_group` and `signal_process`
  are empty and do not deliver a signal. Unlike Unix, a `cancelling` row
  takes effect even if the canceller exits right after writing it, because
  the worker reads the row itself. A worker that does not settle within the
  grace period is terminated and the row ends `interrupted`.
- `vyane dispatch --detach` (and `vyane daemon start`) make the submitting
  process's standard input, output, and error handles non-inheritable
  (`vyane_core::proc::disinherit_standard_handles`) before spawning the
  background process. Windows `CreateProcess` otherwise hands every
  inheritable parent handle to the child, so a caller capturing the
  submitter's output through a pipe would not see EOF until the worker
  exited. The worker's own stdout and stderr still go to the run's
  `task.log`, and its request still arrives over a private stdin pipe. Only
  those three standard handles are changed. Any other inheritable handle the
  caller passed into the submitter is still inherited by the worker: for
  example, under `cmd /c "vyane dispatch --detach ... >nul"` cmd keeps an
  inheritable saved copy of its original stdout, so a caller reading that
  output still waits for the worker to exit. `vyane daemon start` uses the
  same helper but has no dedicated captured-pipe test.
- Production calls of `kill_exact_process_by_fingerprint` are `vyane daemon
  stop` and `vyane task cancel` (through `signal_verified_controller`). The
  fingerprint form is
  `windows:<boot id>:<creation FILETIME>`. A mismatched boot id or creation
  time does not kill. `process_birth_fingerprint` records that identity.
  On non-Windows hosts the function returns false and does not kill.
- `vyane daemon start` on Windows binds
  `vyane_core::localipc::LoopbackDatagramListener` at the control port before
  it publishes the daemon descriptor. `vyane daemon stop` sends
  `stop:<instance_id>` with `send_loopback_datagram`, waits, and only then
  falls back to `kill_exact_process_by_fingerprint`. A missing birth
  fingerprint refuses the force kill. Control directories and files go through
  `vyane_core::securefile` (`make_private`, `private_problem`, `replace`,
  `fsync_directory`). This path is not the old fail-closed "unverifiable
  sidecar kept forever" behavior.
- `securefile` treats a symlink or a mount-point junction at the leaf as a
  link and rejects it. Privacy on Windows is the owner plus a DACL whose allow
  entries are the current user, SYSTEM, Administrators, or OWNER RIGHTS. SQLite
  openers in `vyane-task` (both `tasks.sqlite3` via `SqliteTaskStore` and
  `dispatch.db` via `SqliteDispatchStore`), `vyane-message`, `vyane-agent`, and
  `vyane-goal`, and `FsSessionStore`, use these helpers. In the shared
  `vyane-store` path checks used by all four SQLite stores, concurrent Windows opens tolerate transient WAL/SHM sidecar close delays and
  the non-private-parent inherited ACL tightening window with bounded retries
  (a read-only `AwaitInheritedTightening` wait during strict open without
  mutating ACLs, plus bounded re-verification in `TightenInherited`), while main
  database files, sidecars inside private parent directories, owner/symlink/junction
  checks, and offline tampered sidecars remain strictly fail-closed. Read-only
  inspection through `SessionStore::inspect_snapshot` (`GET /v1/sessions/:id`
  and `vyane_session_inspect`) is strictly non-mutating and does not repair
  permissions or create locks. That is not a claim that every reparse point or
  every inherited ACE has been given a Unix-mode equivalent.
- All four SQLite stores (`vyane-task` for `tasks.sqlite3` and `dispatch.db`,
  `vyane-goal`, `vyane-agent`, `vyane-message`) open their databases through
  the resident `vyane-store` engine (`SqliteEngine`): every same-process
  handle on one database file shares one engine, with one
  `synchronous = FULL` WAL writer connection and a bounded read-only reader
  pool. `enable_wal` verifies `PRAGMA journal_mode = WAL` readback and fails
  closed if SQLite stays in another mode. Engines are keyed by
  `vyane_store::canonical_db_key`, which never creates directories: it calls
  `std::path::absolute`, canonicalizes the deepest existing ancestor, and
  replays not-yet-created trailing components (including `.`/`..` aliases).
  On Windows it strips non-verbatim trailing ASCII dots and spaces while
  preserving verbatim (`\\?\` and `\\?\UNC\`) paths and rejects a dot-only or
  space-only file name (`vyane-goal` also validates every path component up
  front), and on Windows and macOS it folds case through
  `to_uppercase().to_lowercase()` (Linux keeps the exact spelling), so
  case-varied spellings of one physical database share one engine. At-rest
  path, link, and private-permission checks run when an engine opens or
  attaches and then at most once per `DEFAULT_SECURITY_RECHECK_INTERVAL`
  (20 ms) on hot paths, and immediately after a failed check. A database
  deleted at its path is detected at the next recheck. Windows does not allow
  deleting or replacing a file SQLite holds open, so no file identity is
  tracked there; on Unix a file renamed over the path fails the engine closed
  at the next recheck. Sharing is same-process only; cross-process
  concurrency still relies on SQLite WAL, `BEGIN IMMEDIATE`, and
  `busy_timeout`. Read-only schedule listing (`vyane task schedule list`)
  calls `SqliteDispatchStore::list_schedules_readonly` without a read-write
  open: it reuses a resident engine when one exists, otherwise prechecks the
  raw 100-byte SQLite header (failing closed on links, truncated files,
  missing SQLite magic, a foreign `application_id`, or a newer `user_version`
  before SQLite opens the path, so foreign WAL databases do not acquire
  `-wal`/`-shm` sidecars) and reads through a short-lived read-only
  connection. A missing file yields an empty list and is not created.
  `vyane-cli` production code does not depend directly on `rusqlite` (kept in
  `dev-dependencies`).
- Live run ledger (`ledger.jsonl`) appends, monthly `history_archive`
  rotations, and `vyane-ledger::audit` appends lock on sibling
  `.{file}.vyane-lock` files so Windows mandatory `LockFileEx` locking does
  not block concurrent readers. Event-stream handle caching in `vyane-ledger`
  rechecks open file identity on Windows by volume serial plus file index to
  avoid NTFS tunneling stale-handle writes. The run ledger and audit appends
  also keep their data and sibling lock handles open between appends and
  apply the same identity check under the lock, reopening a rotated, removed,
  or replaced file. While a process holds such a cached handle, the parent
  directory of that ledger or audit file cannot be renamed (removing it still
  works); the audit cache lasts for the process lifetime unless an idle entry
  is evicted. Monthly `history_archive` rotation renames the live file while
  the cached handle is open, which works on NTFS (POSIX rename semantics) but
  can fail repeatedly for a resident process on volumes without them, such as
  FAT/exFAT or some SMB shares.
- `EnvPolicy` matches Windows variable names ASCII-case-insensitively. POSIX
  matching stays case-sensitive.
- `CursorCliHarness` (still explicit-only behind `--allow-explicit-harness` and
  excluded from default pools, `auto`, failover, and broadcast) launches Cursor
  CLI directly without `cmd.exe` or `powershell.exe` when the raw
  `cursor-agent.cmd` or `agent.cmd` file is at most 4 KiB and, after CRLF/LF
  normalization and stripping blank and `REM`/`rem` lines, matches one of the
  two built-in Cursor launcher templates line-for-line. Only `CursorCliHarness`
  (and the `cursor-cli` entry in `vyane_harness::probe_harness`, or explicit
  `vyane_harness::probe_binary_with(..., true)`) enables this
  `vyane_core::binaries::resolve_launch` vendor-launcher path; every other CLI
  harness (built-in adapters and `GenericCliHarness`) probes with
  `allow_vendor_launcher = false` (reporting `available: false`,
  `reason: "batch_wrapper_refused"` when pointed at `cursor-agent` or `agent`)
  and, like `vyane-goal` `cmd:` acceptance commands, dispatches through generic
  `vyane_core::binaries::launch_argv`, which never unwraps vendor launchers and
  retains standard unwrappable-batch rules. When matched for `cursor-cli`,
  `resolve_launch_with_path` resolves `<launcher-dir>\node.exe` + `index.js` or
  the unique latest `<launcher-dir>\versions\<version>\node.exe` + `index.js`:
  it matches `cursor-agent.ps1`'s version regex with ASCII case-insensitive hex
  commit hashes, orders primarily by `Parse-VersionString`'s date-only
  `YYYYMMDD` key, adds an `HH-MM-SS` tie-breaker on top of `ps1`'s date key to
  pick the newer (maximum `HHMMSS`) build when every candidate at the maximum
  date carries a `YYYY.MM.DD-HH-MM-SS-<commit>` timestamp with a unique latest
  `HHMMSS`, classifies `versions\` entries on Windows via `DirEntry::metadata()`
  from directory enumeration data without an extra per-entry `stat` syscall
  (failing closed if directory iteration or metadata classification fails, or if
  the enumerated latest version directory disappears before target validation,
  rather than skipping it and falling back to an older version; if a concurrent
  update removes a newer directory before enumeration sees it, only the versions
  still present during enumeration can be considered, which could select an
  older complete version), and refuses directories, disguised interpreters, and
  symlinks/junctions. It then prepends `<index.js>` ahead of the adapter flags
  and injects `CURSOR_INVOKED_AS` through `EnvPolicy` (`NODE_COMPILE_CACHE` is
  not synthesized). `cursor-cli` probes report `reason: "vendor_launcher"`
  (`available: true`), keeping paths omitted unless `--show-paths` is passed.
  `versions\promote-staged.cmd` is intentionally not executed, so staged Cursor
  self-updates are not promoted when Vyane probes or launches Cursor CLI. If a
  future Cursor update changes the `.cmd` launcher text, or if the installation
  directory cannot resolve a unique valid target (for example an empty or
  mid-update `versions\` tree with no complete version, indistinguishable
  maximum-date versions without a unique `HH-MM-SS` winner, missing `node.exe` /
  `index.js`, or a reparse point), vendor resolution fails closed and probing
  safely reports `batch_wrapper_refused`.
- `vyane liveness sandbox-orphans` reads a procfs tree. Without an explicit
  `--proc-root` on a non-Linux host, `scan_codex_sandbox_orphans` returns
  `proc_unavailable`. It does not list or stop Windows job descendants.
- `vyane acp` is a canned stdio stub by default and spawns no process when all
  `VYANE_ACP_*` variables are unset. When `VYANE_ACP_WARM_IDLE` is set to a
  positive millisecond count, it keeps up to `VYANE_ACP_WARM_MAX` (default 32)
  warm sleeper children via `WarmSessionManager`, assigns each child to a
  `JobObject` on Windows, and invokes `reap_orphan_descendants` on
  `session/cancel` (closing the job tree unless `VYANE_ACP_JOB=0`). Opting into
  `--harness <id|auto>`, `VYANE_ACP_REAL=1`, or `VYANE_ACP_BACKEND=service` (with optional
  `VYANE_ACP_TARGET` and `VYANE_ACP_SESSION_STORE=1`) streams real dispatch
  events via `project_session_update` and enables `session/load`, following the
  same Windows harness and direct-HTTP boundaries as `vyane dispatch`.
- The resident AgentRun host is Linux-only: `daemon_agent` is
  `cfg(target_os = "linux")`. A Windows `vyane daemon` still runs the workflow
  supervisor, `resident_broker`, and an optional goal supervisor.
- Native command tools and `AgyHarness` require Linux bubblewrap. The non-Unix
  harness spawn path drops the pinned workdir descriptor, the seccomp filter,
  and the command file descriptors used by the Linux native lane. The opt-in
  `vyane_harness::sandbox` module wires `SandboxWrapConfig` into `CommandSpec`,
  `RunControl`, `ResidentChild::spawn_with_sandbox` (`ResidentChild::spawn`
  stays unchanged with `None`), and `CodexAppServerHarness::with_sandbox_wrap`
  for macOS `/usr/bin/sandbox-exec` direct argv
  execution, and fails closed before spawn with a sanitized typed error on
  Windows (and Linux) rather than launching an unconfined process; default
  spawns leave it disabled, `sandbox::landlock` remains validation-only, and
  `detect_sandbox_capabilities` reports `SandboxBackend::WindowsJobObject` on
  Windows (`process_tree: true`, `filesystem: false`, `network: false`). There
  is still no Windows AppContainer or restricted-token OS sandbox in this tree.

The Windows CI lane is a hard failure gate. Linux and macOS retain their
existing test process splits and Linux sandbox prerequisites.
