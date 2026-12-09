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
  environment, with null stdin, and is assigned to its kill-on-close
  `JobObject` while suspended, so no descendant can start outside the job.
  `Started { pid, pgid: pid }` is then reported synchronously; the detached
  worker records the leader's `windows:<boot id>:<creation FILETIME>` birth
  fingerprint in its private `harness-controller.json`. Only after that
  succeeds, and cancellation, the deadline and any `HarnessSpawnAuthority` are
  rechecked, is the leader resumed (`vyane_core::proc::resume_suspended_process`,
  `NtResumeProcess`). A failed `Started` report, a missing job, or a refused
  release terminates the still-suspended job and reaps the leader before it
  has executed any of its own code. Differences from Unix: there is no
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
  whose leader is gone and records `worker_lost`; a sidecar whose pid now
  belongs to a process with another creation time is refused (nonzero exit,
  nothing terminated, the row stays controllable). A legacy status file is
  checked with `verify_identity` (start time, not a birth fingerprint) and is
  not terminated on Windows: off Unix, `signal_group` and `signal_process`
  are empty and do not deliver a signal.
- `vyane dispatch --detach` (and `vyane daemon start`) make the submitting
  process's standard input, output, and error handles non-inheritable
  (`vyane_core::proc::disinherit_standard_handles`) before spawning the
  background process. Windows `CreateProcess` otherwise hands every
  inheritable parent handle to the child, so a caller capturing the
  submitter's output through a pipe would not see EOF until the worker
  exited. The worker's own stdout and stderr still go to the run's
  `task.log`, and its request still arrives over a private stdin pipe.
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
  `vyane-goal`, and `FsSessionStore`, use these helpers. In `vyane-task`,
  concurrent Windows opens tolerate transient WAL/SHM sidecar close delays and
  the non-private-parent inherited ACL tightening window with bounded retries
  (a read-only `AwaitInheritedTightening` wait during strict open without
  mutating ACLs, plus bounded re-verification in `TightenInherited`), while main
  database files, sidecars inside private parent directories, owner/symlink/junction
  checks, and offline tampered sidecars remain strictly fail-closed. Read-only
  inspection through `SessionStore::inspect_snapshot` (`GET /v1/sessions/:id`
  and `vyane_session_inspect`) is strictly non-mutating and does not repair
  permissions or create locks. That is not a claim that every reparse point or
  every inherited ACE has been given a Unix-mode equivalent.
- All four SQLite stores (`vyane-task`, `vyane-goal`, `vyane-agent`,
  `vyane-message`) serialize same-process SQLite connections per canonical
  database path (`LockedConnection` closes the SQLite `Connection` before
  releasing its mutex guard) and verify `PRAGMA journal_mode = WAL` readback
  via `pragma_update_and_check`, failing closed if SQLite remains in a non-WAL
  mode. All four resolve their lock key (`connection_lock_key` in `vyane-task`,
  `canonical_lock_key` in `vyane-goal`, `vyane-agent`, and `vyane-message`)
  without creating directories on disk: they call `std::path::absolute`,
  canonicalize the deepest existing ancestor, and replay not-yet-created
  trailing components (including `.`/`..` parent-traversal aliases), leaving
  parent-directory creation on write/initialization paths while the lock is
  held. On Windows, all four strip non-verbatim trailing ASCII dots and spaces
  (`trim_windows_component`) on replayed components while preserving verbatim
  (`\\?\` and `\\?\UNC\`) paths and rejecting dot-only or space-only components
  (`vyane-goal` also validates all normal components upfront; `vyane-goal` and
  `vyane-message` also trim non-verbatim trailing dots and spaces on SQLite
  `-wal`/`-shm` sidecar paths so sidecar validation targets the same physical
  files opened by SQLite, whereas `vyane-task` and `vyane-agent` append the
  suffix to the path as given).
  All four fold lock-key casing on Windows (and macOS; Linux preserves exact
  case) so case-varied spellings of one physical database share a single
  process mutex: `vyane-task` folds bidirectionally through
  `to_uppercase().to_lowercase()` (collapsing Unicode case aliases such as
  Greek final sigma and long s before file creation), whereas `vyane-goal`,
  `vyane-agent`, and `vyane-message` fold via `to_lowercase()`. This
  serialization is same-process only; cross-process concurrency continues to
  rely on SQLite WAL, `BEGIN IMMEDIATE`, and `busy_timeout`. Read-only schedule
  listing in `vyane-cli` (`vyane task schedule list`) calls
  `SqliteDispatchStore::list_schedules_readonly` in `vyane-task` directly
  without a read-write open. Under its per-path process lock and after existing
  symlink/junction/sidecar checks, `open_readonly_database` reads and prechecks
  the raw 100-byte SQLite file header as a plain file (opening Windows reparse
  points as themselves and rejecting them, and failing closed on truncated
  files, missing SQLite magic, foreign `application_id`, or newer `user_version`
  before SQLite opens the path so foreign WAL databases do not acquire
  `-wal`/`-shm` sidecars, while deferring an unstamped all-zero header to
  post-open schema checks), then opens with
  `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX | SQLITE_OPEN_NOFOLLOW`,
  returns an empty list when the file is missing, rejects symlinks, junctions,
  non-regular files, and schema mismatches, and closes the SQLite handle before
  releasing its per-path lock; `vyane-cli` production code does not depend
  directly on `rusqlite` (kept in `dev-dependencies`).
- Live run ledger (`ledger.jsonl`) appends, monthly `history_archive`
  rotations, and `vyane-ledger::audit` appends lock on sibling
  `.{file}.vyane-lock` files so Windows mandatory `LockFileEx` locking does
  not block concurrent readers. Event-stream handle caching in `vyane-ledger`
  rechecks open file identity on Windows by volume serial plus file index to
  avoid NTFS tunneling stale-handle writes.
- `EnvPolicy` matches Windows variable names ASCII-case-insensitively. POSIX
  matching stays case-sensitive.
- `vyane liveness sandbox-orphans` reads a procfs tree. Without an explicit
  `--proc-root` on a non-Linux host, `scan_codex_sandbox_orphans` returns
  `proc_unavailable`. It does not list or stop Windows job descendants.
- `vyane acp` is a canned stdio stub by default and spawns no process when all
  `VYANE_ACP_*` variables are unset. When `VYANE_ACP_WARM_IDLE` is set to a
  positive millisecond count, it keeps up to `VYANE_ACP_WARM_MAX` (default 32)
  warm sleeper children via `WarmSessionManager`, assigns each child to a
  `JobObject` on Windows, and invokes `reap_orphan_descendants` on
  `session/cancel` (closing the job tree unless `VYANE_ACP_JOB=0`). Opting into
  `VYANE_ACP_REAL=1` or `VYANE_ACP_BACKEND=service` (with optional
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
