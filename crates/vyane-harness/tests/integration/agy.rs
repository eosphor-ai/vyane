//! Unit & integration tests for [`vyane_harness::AgyHarness`].

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use serde_json::json;
#[cfg(not(target_os = "linux"))]
use tokio_util::sync::CancellationToken;
use vyane_core::env::EnvPolicy;
use vyane_core::error::ErrorKind;
use vyane_core::target::{
    AuthMaterial, AuthStyle, Endpoint, HarnessKind, ModelId, Protocol, Sandbox, Secret,
};
use vyane_core::task::{Effort, GenParams, HarnessLifecycleReporter};
use vyane_core::traits::{Harness, HarnessJob};
use vyane_harness::AgyHarness;
use vyane_harness::agy::{build_agy_stdin_payload, parse_agy_metadata, parse_agy_output};
use vyane_harness::readonly_view::{VIEW_DBUS_SOCKET_KEY, VIEW_HIDE_PATHS_KEY};

fn base_job(workdir: PathBuf) -> HarnessJob {
    HarnessJob {
        prompt: "summarize README".to_owned(),
        model: ModelId::new("example-model-v1"),
        protocol: Protocol::OpenaiResponses,
        endpoint: None,
        params: GenParams::default(),
        workdir: Some(workdir),
        sandbox: Sandbox::ReadOnly,
        resume: None,
        env: EnvPolicy::scrubbed(),
        timeout: None,
        harness_lifecycle_reporter: None,
    }
}

#[test]
fn kind_is_other_agy_and_vendor_argv_keeps_attached_p_flag() {
    let dir = tempfile::tempdir().unwrap();
    let harness = AgyHarness::with_binary("custom-agy")
        .with_allowed_models(["example-model-v1", "example-model-v2"]);

    assert_eq!(harness.kind(), HarnessKind::Other("agy".to_owned()));

    let mut job = base_job(dir.path().to_path_buf());
    job.params.effort = Some(Effort::High);
    job.resume = Some("conv-123".to_owned());
    // Allowed metadata / identity / view keys are cleanly stripped without error.
    job.params.extra.insert("provider".to_owned(), json!("agy"));
    job.params
        .extra
        .insert("owner_user_id".to_owned(), json!("owner-a"));
    job.params
        .extra
        .insert("bound-owner".to_owned(), json!("owner-a"));
    job.params.extra.insert("run_id".to_owned(), json!("r1"));
    job.params
        .extra
        .insert(VIEW_DBUS_SOCKET_KEY.to_owned(), json!("/tmp/bus.sock"));
    job.params
        .extra
        .insert(VIEW_HIDE_PATHS_KEY.to_owned(), json!(["/tmp/hide-me"]));

    let prepared = harness.prepare_launch(&job).unwrap();
    assert_eq!(
        prepared.vendor_argv,
        vec![
            "custom-agy",
            "-p=",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--model",
            "example-model-v1",
            "--effort",
            "high",
            "--conversation",
            "conv-123",
            "--add-dir",
            &dir.path().to_string_lossy(),
        ]
    );
    assert_eq!(
        prepared.stdin_payload,
        build_agy_stdin_payload("summarize README")
    );
    assert_eq!(prepared.dbus_socket.as_deref(), Some("/tmp/bus.sock"));
    assert_eq!(prepared.hide_paths, vec![PathBuf::from("/tmp/hide-me")]);
}

#[test]
fn rejects_write_full_sandbox_endpoint_reporter_and_strict_options() {
    let dir = tempfile::tempdir().unwrap();
    let harness = AgyHarness::new().with_allowed_models(["allowed-model"]);

    // 1. Write and Full sandboxes are refused before spawn.
    for sandbox in [Sandbox::Write, Sandbox::Full] {
        let mut job = base_job(dir.path().to_path_buf());
        job.model = ModelId::new("allowed-model");
        job.sandbox = sandbox;
        let err = harness.prepare_launch(&job).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
    }

    // 2. Non-empty endpoint base_url or auth is refused.
    let mut job_url = base_job(dir.path().to_path_buf());
    job_url.model = ModelId::new("allowed-model");
    job_url.endpoint = Some(Endpoint {
        base_url: "https://example.com/v1".to_owned(),
        auth: None,
    });
    assert_eq!(
        harness.prepare_launch(&job_url).unwrap_err().kind,
        ErrorKind::Unsupported
    );

    let mut job_auth = base_job(dir.path().to_path_buf());
    job_auth.model = ModelId::new("allowed-model");
    job_auth.endpoint = Some(Endpoint {
        base_url: String::new(),
        auth: Some(AuthMaterial {
            style: AuthStyle::Bearer,
            secret: Secret::new("secret"),
        }),
    });
    assert_eq!(
        harness.prepare_launch(&job_auth).unwrap_err().kind,
        ErrorKind::Unsupported
    );

    // 3. Lifecycle reporter is refused because stdin carries the prompt.
    let mut job_rep = base_job(dir.path().to_path_buf());
    job_rep.model = ModelId::new("allowed-model");
    job_rep.harness_lifecycle_reporter = Some(HarnessLifecycleReporter::new(|_| Ok(())));
    assert_eq!(
        harness.prepare_launch(&job_rep).unwrap_err().kind,
        ErrorKind::Unsupported
    );

    // 4. Model validation: empty, whitespace, slash prefix, leading dash, not allowlisted.
    for bad_model in [
        "",
        " allowed-model",
        "allowed-model ",
        "agy/allowed-model",
        "-bad",
        "other-model",
    ] {
        let mut job = base_job(dir.path().to_path_buf());
        job.model = ModelId::new(bad_model);
        assert!(
            harness.prepare_launch(&job).is_err(),
            "expected bad model to fail: {bad_model:?}"
        );
    }

    // 5. Effort validation: xhigh and arbitrary values refused.
    let mut job_xhigh = base_job(dir.path().to_path_buf());
    job_xhigh.model = ModelId::new("allowed-model");
    job_xhigh.params.effort = Some(Effort::Xhigh);
    assert_eq!(
        harness.prepare_launch(&job_xhigh).unwrap_err().kind,
        ErrorKind::Unsupported
    );

    let mut job_max = base_job(dir.path().to_path_buf());
    job_max.model = ModelId::new("allowed-model");
    job_max
        .params
        .extra
        .insert("effort".to_owned(), json!("max"));
    assert_eq!(
        harness.prepare_launch(&job_max).unwrap_err().kind,
        ErrorKind::Unsupported
    );

    // 6. Unknown extra_args key refused (no transparent passthrough).
    let mut job_extra = base_job(dir.path().to_path_buf());
    job_extra.model = ModelId::new("allowed-model");
    job_extra
        .params
        .extra
        .insert("yolo".to_owned(), json!(true));
    let err = harness.prepare_launch(&job_extra).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Unsupported);
    assert!(err.message.contains("yolo"));
}

#[test]
fn parse_ndjson_roundtrip_and_metadata() {
    let lines = vec![
        "starting agy...".to_owned(),
        r#"{"event":"init","init":{"model":"example-model-v1","cwd":"/work"}}"#.to_owned(),
        r#"{"event":"step_update","text":"working"}"#.to_owned(),
        r#"{"event":"result","result":{"status":"SUCCESS","response":"done","conversation_id":"conv-9","duration_seconds":2.5,"usage":{"input_tokens":10,"output_tokens":20,"thinking_tokens":5,"cache_read_tokens":4,"total_tokens":35}}}"#.to_owned(),
    ];
    let parsed = parse_agy_output(&lines);
    assert_eq!(parsed.text, "done");
    assert_eq!(parsed.session_id, "conv-9");
    assert!(parsed.error.is_empty());
    let usage = parsed.usage.unwrap();
    assert_eq!(usage.input_tokens, 10);
    assert_eq!(usage.output_tokens, 20);
    assert_eq!(usage.reasoning_tokens, Some(5));
    assert_eq!(usage.cached_input_tokens, Some(4));

    let meta = parse_agy_metadata(&lines);
    assert_eq!(meta.model.as_deref(), Some("example-model-v1"));
    assert_eq!(meta.duration_ms, Some(2500));
}

#[cfg(not(any(target_os = "linux", windows)))]
#[tokio::test]
async fn non_linux_non_windows_fails_closed_without_running_bare_agy() {
    let dir = tempfile::tempdir().unwrap();
    let harness = AgyHarness::new();
    assert!(!harness.available().await);

    let job = base_job(dir.path().to_path_buf());
    let err = harness
        .run(job, CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Unsupported);
}

#[cfg(windows)]
mod windows {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::*;

    const FAKE_AGY_SOURCE: &str = r##"
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

fn arg_after<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].as_str())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--grandchild-hold") {
        let lock_path = PathBuf::from(&args[1]);
        let ready_path = PathBuf::from(&args[2]);
        let _exclusive = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&lock_path)
            .expect("exclusive grandchild handle");
        fs::write(&ready_path, std::process::id().to_string()).expect("grandchild ready");
        sleep(Duration::from_secs(30));
        return;
    }

    let home = PathBuf::from(env::var_os("HOME").expect("sandbox HOME"));
    assert_eq!(env::var("NO_PROXY").as_deref(), Ok("*"));

    // Interactive login mode: no `-p=` flag.
    if !args.iter().any(|a| a == "-p=") {
        fs::write(home.join("authstore.enc"), b"CANARY_NEVER_PRINT_TOKEN_BODY")
            .expect("write synthetic login store");
        return;
    }

    assert!(
        !args.iter().any(|a| a == "--workspace"),
        "Windows AppContainer launch must never pass --workspace: {args:?}"
    );
    let add_dir_positions: Vec<usize> = args
        .iter()
        .enumerate()
        .filter_map(|(idx, a)| (a == "--add-dir").then_some(idx))
        .collect();
    assert_eq!(
        add_dir_positions.len(),
        1,
        "Windows AppContainer launch must pass exactly one --add-dir (snapshot only): {args:?}"
    );
    let workspace = PathBuf::from(arg_after(&args, "--add-dir").expect("--add-dir"));
    assert_eq!(
        workspace,
        env::current_dir().expect("snapshot cwd"),
        "Windows AppContainer --add-dir must point at snapshot cwd: {args:?}"
    );
    let model = arg_after(&args, "--model").expect("--model");

    let mut stdin_line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut stdin_line)
        .expect("read stdin ndjson");

    if let Some((_, rest)) = stdin_line.split_once("SLEEP_FOR_CANCEL:") {
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        let lock_path = home.join(format!("{tag}.grandchild.lock"));
        let grandchild_ready = home.join(format!("{tag}.grandchild.ready"));
        let mut child = Command::new(env::current_exe().expect("current_exe"))
            .arg("--grandchild-hold")
            .arg(&lock_path)
            .arg(&grandchild_ready)
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("spawn grandchild");
        let start = Instant::now();
        while !grandchild_ready.exists() {
            assert!(start.elapsed() < Duration::from_secs(10), "grandchild ready timeout");
            sleep(Duration::from_millis(10));
        }
        fs::write(home.join(format!("{tag}.ready")), std::process::id().to_string())
            .expect("write ready");
        let _ = child.wait();
        return;
    }

    if stdin_line.contains("EXIT_NONZERO") {
        eprintln!("synthetic agy failure");
        std::process::exit(7);
    }

    let readme = fs::read_to_string(workspace.join("README.md")).expect("read snapshot README");
    assert!(!workspace.join(".env").exists(), ".env must be excluded");
    assert!(
        !workspace.join("hidden-note.txt").exists(),
        "hide_paths entry must be excluded"
    );
    assert_eq!(
        fs::write(workspace.join("tamper.txt"), b"x")
            .expect_err("snapshot must be read-only")
            .raw_os_error(),
        Some(5)
    );

    if let Some((_, after)) = stdin_line.split_once("HOST_WORKDIR=")
        && let Some((host_workdir, _)) = after.split_once("|END_WORKDIR")
    {
        let host_workdir_path = host_workdir.replace("\\\\", "\\");
        assert!(
            !args.iter().any(|a| a == &host_workdir_path),
            "Windows AppContainer child argv must never contain host workdir {host_workdir_path:?}: {args:?}"
        );
        assert_ne!(
            workspace,
            Path::new(&host_workdir_path),
            "Windows AppContainer --add-dir must point at snapshot, never host workdir"
        );
    }

    if let Some((_, after)) = stdin_line.split_once("HOST_SENTINEL=")
        && let Some((sentinel, _)) = after.split_once("|END_SENTINEL")
    {
        let sentinel_path = sentinel.replace("\\\\", "\\");
        assert_eq!(
            fs::read(Path::new(&sentinel_path))
                .expect_err("host file outside container must be denied")
                .raw_os_error(),
            Some(5)
        );
    }

    let clean_readme = readme.trim();
    println!(r#"{{"event":"init","init":{{"model":"{model}"}}}}"#);
    println!(
        r#"{{"event":"result","result":{{"status":"SUCCESS","response":"isolated:{clean_readme}","conversation_id":"conv-win-42","duration_seconds":0.05,"usage":{{"input_tokens":14,"output_tokens":9,"thinking_tokens":3,"total_tokens":26}}}}}}"#
    );
    io::stdout().flush().expect("flush stdout");
}
"##;

    struct IsolatedFixture {
        temp: tempfile::TempDir,
        ac_root: PathBuf,
        profile: String,
        bin_dir: PathBuf,
        fake_agy: PathBuf,
        workspace: PathBuf,
        host_sentinel: PathBuf,
    }

    impl IsolatedFixture {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            let ac_root = temp.path().join("ac-root");
            let profile = format!("vyane.agy.test.{}", uuid::Uuid::now_v7());
            let bin_dir = temp.path().join("bin");
            let workspace = temp.path().join("workspace");
            let private_dir = temp.path().join("host-private");
            fs::create_dir_all(&bin_dir).unwrap();
            fs::create_dir_all(&workspace).unwrap();
            fs::create_dir_all(&private_dir).unwrap();

            fs::write(workspace.join("README.md"), b"hello-from-snapshot\n").unwrap();
            fs::write(workspace.join(".env"), b"SECRET=must-not-copy\n").unwrap();
            fs::write(workspace.join("hidden-note.txt"), b"hidden\n").unwrap();
            let host_sentinel = private_dir.join("sentinel.txt");
            fs::write(&host_sentinel, b"host-only-secret\n").unwrap();

            let src_path = temp.path().join("fake_agy.rs");
            fs::write(&src_path, FAKE_AGY_SOURCE).unwrap();
            let fake_agy = bin_dir.join("agy.exe");
            let mut compiler =
                Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
            compiler
                .arg(&src_path)
                .arg("--edition=2024")
                .arg("-o")
                .arg(&fake_agy);
            if let Some(linker) = std::env::var_os("CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER") {
                compiler
                    .arg("-C")
                    .arg(format!("linker={}", linker.to_string_lossy()));
            }
            let out = compiler.output().unwrap();
            assert!(
                out.status.success(),
                "rustc failed to build fake agy.exe: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            Self {
                temp,
                ac_root,
                profile,
                bin_dir,
                fake_agy,
                workspace,
                host_sentinel,
            }
        }

        fn parent_env(&self) -> Vec<(String, String)> {
            vec![
                ("PATH".to_owned(), self.bin_dir.display().to_string()),
                (
                    vyane_win_sandbox::ROOT_ENV.to_owned(),
                    self.ac_root.display().to_string(),
                ),
                (
                    vyane_win_sandbox::TEST_PROFILE_ENV.to_owned(),
                    self.profile.clone(),
                ),
            ]
        }

        fn harness(&self) -> AgyHarness {
            AgyHarness::with_binary_and_parent_env_for_tests("agy", self.parent_env())
        }

        fn login(&self) {
            let mut child =
                vyane_win_sandbox::login_with_profile(&self.ac_root, &self.fake_agy, &self.profile)
                    .unwrap();
            let start = Instant::now();
            loop {
                if let Some(code) = child.wait_timeout(Duration::from_millis(25)).unwrap() {
                    assert_eq!(code, 0, "fake login exited non-zero");
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(15), "login timed out");
            }
        }
    }

    impl Drop for IsolatedFixture {
        fn drop(&mut self) {
            let _ = vyane_win_sandbox::uninstall_with_profile(&self.ac_root, &self.profile);
            let _ = fs::remove_dir_all(self.temp.path());
        }
    }

    #[tokio::test]
    async fn windows_uninitialized_refuses_and_guides_to_login_without_side_effects() {
        let fx = IsolatedFixture::new();
        let harness = fx.harness();

        assert!(!harness.available().await);

        for mode in [Sandbox::Write, Sandbox::Full] {
            let mut job = base_job(fx.workspace.clone());
            job.sandbox = mode;
            let err = harness
                .run(job, CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(err.kind, ErrorKind::Unsupported);
            assert!(!fx.ac_root.exists());
        }

        let err = harness
            .run(base_job(fx.workspace.clone()), CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Unsupported);
        assert!(
            err.message.contains("vyane sandbox agy login"),
            "expected guidance to run `vyane sandbox agy login`, got: {}",
            err.message
        );
        assert!(!fx.ac_root.exists(), "read-only probe must not create root");
        assert!(
            !vyane_win_sandbox::status_with_profile(&fx.ac_root, &fx.profile)
                .unwrap()
                .registered,
            "read-only probe must not register profile"
        );
    }

    #[tokio::test]
    async fn windows_appcontainer_executes_readonly_and_tears_down_on_cancel_and_timeout() {
        let fx = IsolatedFixture::new();
        fx.login();
        let harness = fx.harness();

        assert!(harness.available().await);
        let cap = vyane_harness::sandbox::probe_windows_appcontainer_with_profile(
            &fx.ac_root,
            &fx.profile,
        )
        .unwrap()
        .expect("ready WindowsAppContainer capability");
        assert_eq!(
            cap.backend,
            vyane_harness::SandboxBackend::WindowsAppContainer
        );
        assert!(cap.filesystem && !cap.network && cap.process_tree);

        // Even when logged in and ready, Write and Full sandboxes remain refused before spawn.
        for mode in [Sandbox::Write, Sandbox::Full] {
            let mut job = base_job(fx.workspace.clone());
            job.sandbox = mode;
            let err = harness
                .run(job, CancellationToken::new())
                .await
                .unwrap_err();
            assert_eq!(err.kind, ErrorKind::Unsupported);
        }
        assert_eq!(fs::read_dir(fx.ac_root.join("work")).unwrap().count(), 0);

        // Normal read-only turn inside real Windows AppContainer.
        let mut job = base_job(fx.workspace.clone());
        job.prompt = format!(
            "check isolation HOST_WORKDIR={}|END_WORKDIR HOST_SENTINEL={}|END_SENTINEL",
            fx.workspace.display(),
            fx.host_sentinel.display()
        );
        job.params
            .extra
            .insert(VIEW_HIDE_PATHS_KEY.to_owned(), json!(["hidden-note.txt"]));
        let outcome = harness.run(job, CancellationToken::new()).await.unwrap();
        assert_eq!(outcome.text, "isolated:hello-from-snapshot");
        assert_eq!(outcome.native_session_id.as_deref(), Some("conv-win-42"));
        assert_eq!(outcome.model.as_deref(), Some("example-model-v1"));
        assert_eq!(outcome.exit_code, 0);
        let usage = outcome.usage.expect("usage");
        assert_eq!(usage.input_tokens, 14);
        assert_eq!(usage.output_tokens, 9);
        assert_eq!(usage.reasoning_tokens, Some(3));
        assert_eq!(fs::read_dir(fx.ac_root.join("work")).unwrap().count(), 0);

        // Cancellation drops the AppContainer guard, killing both child and grandchild.
        let cancel = CancellationToken::new();
        let mut cancel_job = base_job(fx.workspace.clone());
        cancel_job.prompt = "SLEEP_FOR_CANCEL:cancel_case".to_owned();
        let ready_file = fx.ac_root.join("home").join("cancel_case.ready");
        let grandchild_lock = fx.ac_root.join("home").join("cancel_case.grandchild.lock");
        let cancel_trigger = cancel.clone();
        let watcher = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !ready_file.exists() {
                assert!(
                    Instant::now() < deadline,
                    "cancel_case did not become ready"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            cancel_trigger.cancel();
        });
        let cancel_err = harness.run(cancel_job, cancel).await.unwrap_err();
        watcher.await.unwrap();
        assert_eq!(cancel_err.kind, ErrorKind::Cancelled);
        // Opening the share_mode(0) file proves the kernel closed the killed grandchild's handle.
        fs::File::open(&grandchild_lock)
            .expect("grandchild process must be terminated before run() returns");
        assert_eq!(fs::read_dir(fx.ac_root.join("work")).unwrap().count(), 0);

        // Timeout also kills the entire AppContainer Job Object and cleans up work/<uuid>.
        let mut timeout_job = base_job(fx.workspace.clone());
        timeout_job.prompt = "SLEEP_FOR_CANCEL:timeout_case".to_owned();
        timeout_job.timeout = Some(Duration::from_millis(400));
        let timeout_err = harness
            .run(timeout_job, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(timeout_err.kind, ErrorKind::Timeout);
        let timeout_lock = fx.ac_root.join("home").join("timeout_case.grandchild.lock");
        if timeout_lock.exists() {
            fs::File::open(&timeout_lock).expect("timed-out grandchild process must be terminated");
        }
        assert_eq!(fs::read_dir(fx.ac_root.join("work")).unwrap().count(), 0);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use vyane_harness::readonly_view::is_readonly_view_argv;

    #[test]
    fn linux_readonly_view_wraps_vendor_argv_and_fails_closed_when_bwrap_missing() {
        let root = tempfile::tempdir().unwrap();
        let workdir = root.path().join("work");
        let state_dir = root.path().join("state");
        let bin_dir = root.path().join("bin");
        fs::create_dir_all(&workdir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let harness = AgyHarness::with_binary("agy").with_state_dir(&state_dir);
        let job = base_job(workdir.clone());

        // Missing bwrap fails closed with Unsupported.
        let empty_dir = root.path().join("empty");
        fs::create_dir_all(&empty_dir).unwrap();
        let empty_path = OsString::from(&empty_dir);
        let missing_err = harness
            .build_readonly_view_argv(&job, Some(&empty_path))
            .unwrap_err();
        assert_eq!(missing_err.kind, ErrorKind::Unsupported);
        assert!(missing_err.message.contains("bwrap"));

        // With a bwrap binary on PATH, the wrapped argv starts with the
        // read-only view prefix and ends with `-- agy -p= ...`.
        let fake_bwrap = bin_dir.join("bwrap");
        fs::write(&fake_bwrap, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&fake_bwrap, fs::Permissions::from_mode(0o755)).unwrap();
        let path_val = OsString::from(&bin_dir);

        let (wrapped, _prepared, resolved_state) = harness
            .build_readonly_view_argv(&job, Some(&path_val))
            .unwrap();
        assert_eq!(resolved_state, state_dir);
        assert!(is_readonly_view_argv(&wrapped));
        let sep_idx = wrapped.iter().position(|tok| tok == "--").unwrap();
        assert_eq!(wrapped[sep_idx + 1], "agy");
        assert_eq!(wrapped[sep_idx + 2], "-p=");
    }
}
