//! Opt-in explicit harness dispatch and read-only quota fee/equiv views.

#![allow(clippy::unwrap_used, clippy::float_cmp)]

use crate::common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::Duration;

use assert_cmd::Command;
use chrono::DateTime;
use serde_json::{Value, json};

const SENTINEL: &str = "SENTINEL-QUOTA-SECRET";
const EXPLICIT_REJECTION: &str = "--allow-explicit-harness";

fn vyane(dir: &Path) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env("VYANE_DATA_DIR", dir.join("vyane-data"))
        .env("HOME", dir.join("home"))
        .env("USERPROFILE", dir.join("home"))
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .env_remove("RUST_LOG")
        .current_dir(dir)
        .timeout(Duration::from_secs(30));
    command
}

fn output_text(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn assert_exit_2(output: &Output, needle: &str) {
    let (stdout, stderr) = output_text(output);
    assert_eq!(
        output.status.code(),
        Some(2),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(stderr.contains(needle), "stderr missing {needle}: {stderr}");
}

fn data_dir(dir: &Path) -> PathBuf {
    dir.join("vyane-data")
}

fn write_profiles(dir: &Path) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(
        &path,
        r#"
[providers.example]
base_url = "https://example.invalid"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "test-model"

[profiles.with-agy]
provider = "example"
protocol = "openai_chat"
harness = "none"
model = "test-model"
failover = ["agy-only"]

[profiles.agy-only]
provider = "example"
protocol = "openai_chat"
harness = "agy"
model = "test-model"
"#,
    )
    .unwrap();
    path
}

fn install_agy_marker(dir: &Path) -> (PathBuf, PathBuf) {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = dir.join("agy-spawned");
    let marker_text = marker.display().to_string();
    assert!(
        !marker_text.contains('"') && !marker_text.contains('\n'),
        "marker path must be embeddable"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let program = bin.join("agy");
        fs::write(
            &program,
            format!("#!/bin/sh\nprintf spawned > \"{marker_text}\"\n"),
        )
        .unwrap();
        let mut permissions = fs::metadata(&program).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&program, permissions).unwrap();
    }
    #[cfg(windows)]
    {
        let program = bin.join("agy.cmd");
        fs::write(
            &program,
            format!("@echo off\r\necho spawned>\"{marker_text}\"\r\n"),
        )
        .unwrap();
    }
    (bin, marker)
}

fn prepend_path(command: &mut Command, bin: &Path) {
    let mut path = bin.as_os_str().to_owned();
    path.push(if cfg!(windows) { ";" } else { ":" });
    if let Some(existing) = std::env::var_os("PATH") {
        path.push(existing);
    }
    command.env("PATH", path);
}

#[test]
fn dispatch_allow_explicit_harness_rejects_auto_exit_2() {
    let dir = common::private_tempdir();
    let (bin, marker) = install_agy_marker(dir.path());
    let mut command = vyane(dir.path());
    prepend_path(&mut command, &bin);
    let output = command
        .args([
            "dispatch",
            "--target",
            "auto",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(
        &output,
        "--allow-explicit-harness cannot be combined with --target auto",
    );
    assert!(!marker.exists(), "explicit rejection must not spawn");
    assert!(!data_dir(dir.path()).exists());
}

#[test]
fn dispatch_allow_explicit_harness_rejects_detach_exit_2() {
    let dir = common::private_tempdir();
    let (bin, marker) = install_agy_marker(dir.path());

    let mut detach = vyane(dir.path());
    prepend_path(&mut detach, &bin);
    let detach_output = detach
        .args([
            "dispatch",
            "--target",
            "agy-test",
            "--allow-explicit-harness",
            "--detach",
            "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(
        &detach_output,
        "--allow-explicit-harness cannot be combined with --detach",
    );
    assert!(!marker.exists());
    assert!(!data_dir(dir.path()).exists());
}

#[test]
fn dispatch_allow_explicit_harness_rejects_failover_profile_exit_2() {
    let dir = common::private_tempdir();
    let config = write_profiles(dir.path());
    let (bin, marker) = install_agy_marker(dir.path());
    let mut command = vyane(dir.path());
    prepend_path(&mut command, &bin);
    let output = command
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "--target",
            "with-agy",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(
        &output,
        "cannot be used with failover chains containing explicit-only harnesses",
    );
    assert!(output_text(&output).1.contains(EXPLICIT_REJECTION));
    assert!(!marker.exists());
    assert!(!data_dir(dir.path()).exists());
}

#[test]
fn dispatch_agy_without_flag_fails_unsupported_and_with_flag_write_fails_capability_admission() {
    let dir = common::private_tempdir();
    let config = write_profiles(dir.path());
    let (bin, marker) = install_agy_marker(dir.path());
    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).unwrap();

    let mut without = vyane(dir.path());
    prepend_path(&mut without, &bin);
    let unsupported = without
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "--target", "agy-only", "hello"])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&unsupported);
    assert!(
        !unsupported.status.success(),
        "stdout={stdout} stderr={stderr}"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.contains("CLI harness is not supported by this assembler"),
        "{combined}"
    );
    assert!(!marker.exists(), "unsupported harness must not spawn");

    let mut with_flag = vyane(dir.path());
    prepend_path(&mut with_flag, &bin);
    let admitted = with_flag
        .arg("--config")
        .arg(&config)
        .arg("dispatch")
        .arg("--target")
        .arg("agy-only")
        .arg("--allow-explicit-harness")
        .arg("--sandbox")
        .arg("write")
        .arg("--workdir")
        .arg(&workdir)
        .arg("hello")
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&admitted);
    assert!(
        !admitted.status.success(),
        "stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.contains("rejected primary target"),
        "capability admission should reject before spawn: {stderr}"
    );
    if cfg!(target_os = "linux") {
        assert!(
            stderr.contains("local_editing_unavailable"),
            "chat-only agy cannot satisfy write: {stderr}"
        );
    } else {
        assert!(
            stderr.contains("workdir_pinning_unavailable"),
            "non-Linux write admission fails closed before spawn: {stderr}"
        );
    }
    assert!(
        !stderr.contains("CLI harness is not supported by this assembler"),
        "{stderr}"
    );
    assert!(!marker.exists(), "capability admission must not spawn");
}

#[test]
fn profile_effort_outside_the_harness_levels_is_refused_with_an_actionable_message() {
    let dir = common::private_tempdir();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        r#"
[providers.example]
base_url = "https://example.invalid"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "test-model"

[profiles.agy-xhigh]
provider = "example"
protocol = "openai_chat"
harness = "agy"
model = "test-model"

[profiles.agy-xhigh.params]
effort = "xhigh"
"#,
    )
    .unwrap();
    let (bin, marker) = install_agy_marker(dir.path());

    let mut command = vyane(dir.path());
    prepend_path(&mut command, &bin);
    let output = command
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "--target",
            "agy-xhigh",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert!(!output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(
        stderr.contains(
            "harness `agy` does not support effort `xhigh` (supported levels: low, medium, \
             high); choose a supported level or remove `effort` from the profile params"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("sandbox"), "{stderr}");
    assert!(!marker.exists(), "effort refusal must not spawn");
}

/// A profile effort on a harness that maps no effort is dropped with a
/// visible warning instead of failing the run.
#[test]
#[cfg(unix)]
fn profile_effort_on_a_harness_without_effort_is_ignored_with_a_warning() {
    use std::os::unix::fs::PermissionsExt;

    let dir = common::private_tempdir();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        r#"
[providers.cursor]
base_url = ""
auth_style = "bearer"
protocol = "openai_chat"
default_model = ""

[profiles.cursor]
provider = "cursor"
protocol = "openai_chat"
harness = "cursor-cli"
model = ""

[profiles.cursor.params]
effort = "high"
"#,
    )
    .unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let argv_log = dir.path().join("cursor-argv");
    let program = bin.join("cursor-agent");
    fs::write(
        &program,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nprintf '%s\\n' '{}'\n",
            argv_log.display(),
            r#"{"type":"result","subtype":"success","is_error":false,"result":"ok","session_id":"6d3e16b9-8745-4b30-8f33-a676c1ae1dde"}"#
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&program).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&program, permissions).unwrap();

    let mut command = vyane(dir.path());
    prepend_path(&mut command, &bin);
    let output = command
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "--target",
            "cursor",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("ok"), "{stdout}");
    assert!(
        stderr.contains("harness `cursor-cli` maps no effort level; ignoring effort `high`"),
        "{stderr}"
    );
    let argv = fs::read_to_string(&argv_log).unwrap();
    assert!(!argv.contains("effort"), "{argv}");
}

#[test]
#[cfg(windows)]
fn windows_cursor_vendor_launcher_dispatches_node_directly_with_metacharacters() {
    use std::sync::OnceLock;

    const CURSOR_CMD: &str = concat!(
        "@echo off\r\n",
        "rem cursor-agent-promote-staged\r\n",
        "if exist \"%~dp0versions\\promote-staged.cmd\" call \"%~dp0versions\\promote-staged.cmd\"\r\n",
        "if errorlevel 1 exit /b 1\r\n",
        "@echo off\n",
        "setlocal enabledelayedexpansion\n",
        "set \"CURSOR_INVOKED_AS=%~nx0\"\n",
        "\n",
        "REM Get the directory of this script\n",
        "set \"SCRIPT_DIR=%~dp0\"\n",
        "REM Remove trailing backslash\n",
        "if \"%SCRIPT_DIR:~-1%\"==\"\\\" set \"SCRIPT_DIR=%SCRIPT_DIR:~0,-1%\"\n",
        "\n",
        "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%SCRIPT_DIR%\\cursor-agent.ps1\" %*\n",
    );

    const FAKE_CURSOR_NODE_RS: &str = r##"
use std::collections::HashMap;
use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::Path;

const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn hex_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn ancestor_chain() -> Vec<String> {
    let mut table: HashMap<u32, (u32, String)> = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if !snap.is_null() && snap != INVALID_HANDLE_VALUE {
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut entry);
            while ok != 0 {
                let nul = entry
                    .sz_exe_file
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.sz_exe_file.len());
                let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]);
                table.insert(entry.th32_process_id, (entry.th32_parent_process_id, name));
                ok = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
    }
    let mut chain = Vec::new();
    let mut cur = std::process::id();
    for _ in 0..16 {
        let Some((ppid, name)) = table.get(&cur) else {
            break;
        };
        chain.push(name.clone());
        if name.eq_ignore_ascii_case("vyane.exe") || *ppid == 0 || *ppid == cur {
            break;
        }
        cur = *ppid;
    }
    chain
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let index_path = Path::new(&args[1]);
    let install_root = index_path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("install root from versions/<ver>/index.js");
    let capture = install_root.join("capture.txt");

    let mut out = String::new();
    for arg in &args {
        out.push_str("ARG:");
        out.push_str(&hex_encode(arg));
        out.push('\n');
    }
    for proc_name in ancestor_chain() {
        out.push_str("PROC:");
        out.push_str(&proc_name);
        out.push('\n');
    }
    match env::var("CURSOR_INVOKED_AS") {
        Ok(val) => {
            out.push_str("INVOKED_AS:");
            out.push_str(&hex_encode(&val));
            out.push('\n');
        }
        Err(_) => out.push_str("INVOKED_AS:NONE\n"),
    }
    for key in [
        "NODE_COMPILE_CACHE",
        "CURSOR_API_KEY",
        "CURSOR_API_ENDPOINT",
        "UNALLOWED_PARENT_CANARY",
    ] {
        let state = if env::var_os(key).is_some() {
            "PRESENT"
        } else {
            "NONE"
        };
        out.push_str(&format!("ENV_{key}:{state}\n"));
    }
    fs::write(capture, out).expect("write capture.txt");

    println!(
        r#"{{"type":"result","subtype":"success","is_error":false,"result":"cursor direct launch ok","session_id":"6d3e16b9-8745-4b30-8f33-a676c1ae1dde"}}"#
    );
}
"##;

    fn fake_cursor_node_exe() -> &'static Path {
        static EXE: OnceLock<PathBuf> = OnceLock::new();
        EXE.get_or_init(|| {
            let dir =
                std::env::temp_dir().join(format!("vyane-cli-cursor-node-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let src = dir.join("fake_cursor_node.rs");
            fs::write(&src, FAKE_CURSOR_NODE_RS).unwrap();
            let exe = dir.join("fake-cursor-node.exe");
            let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let status = std::process::Command::new(rustc)
                .args(["--edition", "2021", "-o"])
                .arg(&exe)
                .arg(&src)
                .status()
                .unwrap();
            assert!(
                status.success(),
                "rustc failed to build fake-cursor-node.exe"
            );
            exe
        })
    }

    fn hex_decode(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        String::from_utf8(bytes).unwrap()
    }

    let dir = common::private_tempdir();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        r#"
[providers.cursor]
base_url = ""
auth_style = "bearer"
protocol = "openai_chat"
default_model = ""

[profiles.cursor]
provider = "cursor"
protocol = "openai_chat"
harness = "cursor-cli"
model = ""
"#,
    )
    .unwrap();

    let cursor_root = dir.path().join("cursor-install");
    let old_ver = cursor_root.join("versions").join("2026.10.22-27dcf5f");
    let latest_ver = cursor_root.join("versions").join("2026.12.04-3564be9");
    fs::create_dir_all(&old_ver).unwrap();
    fs::create_dir_all(&latest_ver).unwrap();

    let shell_marker = dir.path().join("shell-chain-ran");
    fs::write(cursor_root.join("cursor-agent.cmd"), CURSOR_CMD).unwrap();
    fs::write(
        cursor_root.join("versions").join("promote-staged.cmd"),
        format!("@echo promote>\"{}\"\r\n", shell_marker.display()),
    )
    .unwrap();
    fs::write(
        cursor_root.join("cursor-agent.ps1"),
        format!(
            "Set-Content -LiteralPath '{}' -Value ps1\r\n",
            shell_marker.display()
        ),
    )
    .unwrap();

    // Older version holds an unusable stub so picking it would fail.
    fs::write(old_ver.join("node.exe"), b"MZ-not-selected").unwrap();
    fs::write(old_ver.join("index.js"), b"// old").unwrap();

    let expected_node = latest_ver.join("node.exe");
    let expected_index = latest_ver.join("index.js");
    fs::copy(fake_cursor_node_exe(), &expected_node).unwrap();
    fs::write(&expected_index, b"// latest cursor entrypoint\n").unwrap();

    let capture_file = cursor_root.join("capture.txt");
    let tricky_prompt = r#"check & | "quoted" ^ %PATH% %CURSOR_INVOKED_AS% < > !"#;

    // 1. Without `--allow-explicit-harness`, cursor-cli remains refused before spawn.
    let mut denied = vyane(dir.path());
    denied.env("PATH", &cursor_root);
    let denied_out = denied
        .arg("--config")
        .arg(&config)
        .args(["dispatch", "--target", "cursor", "--", tricky_prompt])
        .output()
        .unwrap();
    assert!(!denied_out.status.success());
    assert!(!capture_file.exists());
    assert!(!shell_marker.exists());

    // 2. With `--allow-explicit-harness`, vyane spawns `<latest>\node.exe`
    //    directly with `<latest>\index.js` as argv[1] and `CURSOR_INVOKED_AS`
    //    injected via EnvPolicy.
    let mut command = vyane(dir.path());
    command
        .env("PATH", &cursor_root)
        .env("UNALLOWED_PARENT_CANARY", "must-be-scrubbed")
        .env("CURSOR_API_KEY", "must-be-removed")
        .env("CURSOR_API_ENDPOINT", "https://must-be-removed.invalid");
    let output = command
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "--target",
            "cursor",
            "--allow-explicit-harness",
            "--",
            tricky_prompt,
        ])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(stdout.contains("cursor direct launch ok"), "{stdout}");
    assert!(
        !shell_marker.exists(),
        "neither cmd.exe nor powershell.exe may run"
    );

    let raw_capture = fs::read_to_string(&capture_file).unwrap();
    let mut captured_args = Vec::new();
    let mut proc_chain = Vec::new();
    let mut invoked_as = None;
    let mut env_states = std::collections::BTreeMap::new();
    for line in raw_capture.lines() {
        if let Some(hex) = line.strip_prefix("ARG:") {
            captured_args.push(hex_decode(hex));
        } else if let Some(proc_name) = line.strip_prefix("PROC:") {
            proc_chain.push(proc_name.to_ascii_lowercase());
        } else if let Some(val) = line.strip_prefix("INVOKED_AS:") {
            invoked_as = (val != "NONE").then(|| hex_decode(val));
        } else if let Some((k, v)) = line.split_once(':') {
            env_states.insert(k.to_owned(), v.to_owned());
        }
    }

    assert!(
        captured_args[0].eq_ignore_ascii_case(&expected_node.display().to_string()),
        "argv[0] must be latest node.exe, got: {:?}",
        captured_args
    );
    assert!(
        captured_args[1].eq_ignore_ascii_case(&expected_index.display().to_string()),
        "first argument after node.exe must be index.js, got: {:?}",
        captured_args
    );
    assert_eq!(captured_args[2], "-p");
    assert_eq!(captured_args[captured_args.len() - 2], "--");
    assert_eq!(
        captured_args.last().map(String::as_str),
        Some(tricky_prompt),
        "metacharacters (& | \" ^ %) must arrive untouched"
    );
    assert_eq!(invoked_as.as_deref(), Some("cursor-agent.cmd"));
    assert_eq!(
        env_states.get("ENV_NODE_COMPILE_CACHE").map(String::as_str),
        Some("NONE")
    );
    assert_eq!(
        env_states.get("ENV_CURSOR_API_KEY").map(String::as_str),
        Some("NONE")
    );
    assert_eq!(
        env_states
            .get("ENV_CURSOR_API_ENDPOINT")
            .map(String::as_str),
        Some("NONE")
    );
    assert_eq!(
        env_states
            .get("ENV_UNALLOWED_PARENT_CANARY")
            .map(String::as_str),
        Some("NONE"),
        "EnvPolicy scrubbing must remain intact"
    );

    // Process chain from child `node.exe` up to `vyane.exe`: immediate parent
    // is `vyane.exe`, with no `cmd.exe` or `powershell.exe` anywhere in between.
    assert_eq!(
        proc_chain,
        vec!["node.exe", "vyane.exe"],
        "unexpected launch chain: {proc_chain:?}"
    );
}

#[test]
fn quota_fee_valid_and_window_hours_and_unknown_honesty() {
    let dir = common::private_tempdir();
    let fees = dir.path().join("fees.json");
    fs::write(
        &fees,
        r#"[
  {"id":"known","amount":20,"currency":"USD","billing_cycle":"monthly"},
  {"id":"mystery","amount":null,"currency":"USD"}
]
"#,
    )
    .unwrap();

    let mut configured = vyane(dir.path());
    let configured = configured
        .args(["quota", "fee", "--json", "--file"])
        .arg(&fees)
        .output()
        .unwrap();
    assert!(
        configured.status.success(),
        "{}",
        output_text(&configured).1
    );
    let doc = json_stdout(&configured);
    assert_eq!(doc["schema"], "vyane-quota-fee-view.v1");
    assert_eq!(doc["mode"], "configured");
    let known = fee_entry(&doc, "known");
    let mystery = fee_entry(&doc, "mystery");
    assert_eq!(known["status"], "ok");
    assert_eq!(known["amount"].as_f64(), Some(20.0));
    assert_eq!(mystery["status"], "unknown_amount");
    assert!(mystery["amount"].is_null());
    assert_ne!(mystery["amount"], json!(0.0));
    assert!(
        doc["unknown_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "mystery")
    );

    let mut allocated = vyane(dir.path());
    let allocated = allocated
        .args(["quota", "fee", "--json", "--window-hours", "24", "--file"])
        .arg(&fees)
        .output()
        .unwrap();
    assert!(allocated.status.success(), "{}", output_text(&allocated).1);
    let doc = json_stdout(&allocated);
    assert_eq!(doc["schema"], "vyane-quota-fee-view.v1");
    assert_eq!(doc["mode"], "allocated");
    let known = fee_entry(&doc, "known");
    let mystery = fee_entry(&doc, "mystery");
    let amount = known["allocated_amount"].as_f64().unwrap();
    assert!(
        (amount - (20.0 / 30.0)).abs() < 1e-6,
        "prorated amount {amount}"
    );
    assert!(mystery["allocated_amount"].is_null());
    assert_ne!(mystery["allocated_amount"], json!(0.0));
    let total = doc["currency_totals"]["USD"].as_f64().unwrap();
    assert!(
        (total - amount).abs() < 1e-9,
        "total {total} amount {amount}"
    );

    for hours in ["0", "-5"] {
        let mut rejected = vyane(dir.path());
        let rejected = rejected
            .args(["quota", "fee", "--window-hours", hours, "--file"])
            .arg(&fees)
            .output()
            .unwrap();
        assert_eq!(
            rejected.status.code(),
            Some(2),
            "window {hours}: {}",
            output_text(&rejected).1
        );
    }
}

#[test]
fn quota_fee_rejects_api_cost_keys() {
    let dir = common::private_tempdir();
    let fees = dir.path().join("fees.json");
    fs::write(
        &fees,
        r#"[{"id":"api-only","currency":"USD","cost_usd":42.0}]"#,
    )
    .unwrap();
    let mut command = vyane(dir.path());
    let output = command
        .args(["quota", "fee", "--json", "--file"])
        .arg(&fees)
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert_eq!(output.status.code(), Some(2), "{stdout} {stderr}");
    let doc = json_stdout(&output);
    let row = fee_entry(&doc, "api-only");
    assert_eq!(row["status"], "invalid");
    assert_eq!(row["error"]["code"], "api_cost_is_not_subscription_fee");
    assert!(row["amount"].is_null());
    assert!(doc["currency_totals"].as_object().unwrap().is_empty());
}

#[test]
fn quota_fee_rejects_missing_malformed_and_symlink() {
    let dir = common::private_tempdir();
    let missing = dir.path().join("missing-fees.json");
    let mut command = vyane(dir.path());
    let output = command
        .args(["quota", "fee", "--file"])
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output).1);

    let malformed = dir.path().join("malformed.json");
    fs::write(&malformed, format!(r#"{{"id":"leak","note":"{SENTINEL}""#)).unwrap();
    let mut command = vyane(dir.path());
    let output = command
        .args(["quota", "fee", "--file"])
        .arg(&malformed)
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert_eq!(output.status.code(), Some(2), "{stdout} {stderr}");
    assert!(!stdout.contains(SENTINEL), "{stdout}");
    assert!(!stderr.contains(SENTINEL), "{stderr}");

    let valid = dir.path().join("valid-fees.json");
    fs::write(&valid, r#"[{"id":"known","amount":20,"currency":"USD"}]"#).unwrap();
    assert_symlink_or_junction_rejected(dir.path(), &valid);
}

#[test]
fn quota_equiv_valid_summary_and_unknown_share_honesty() {
    let dir = common::private_tempdir();
    let samples = dir.path().join("samples.jsonl");
    fs::write(
        &samples,
        format!(
            "{}\n{}\n{SENTINEL} not-json\n",
            sample_line("anthropic", "weekly", 1_000, 10.0, 5_000_000_000_000),
            sample_line("anthropic", "weekly", 2_000, 30.0, 5_000_000_000_000),
        ),
    )
    .unwrap();
    let priced_calls = dir.path().join("priced.jsonl");
    fs::write(
        &priced_calls,
        r#"{"ts_ms":1500,"provider":"anthropic","model":"model-a","usd":2.0}
"#,
    )
    .unwrap();
    let unknown_calls = dir.path().join("unknown.jsonl");
    fs::write(
        &unknown_calls,
        r#"{"ts_ms":1500,"provider":"anthropic","model":"model-a","usd":2.0}
{"ts_ms":1600,"provider":"anthropic","model":"model-b","usd":null}
"#,
    )
    .unwrap();

    let mut priced = vyane(dir.path());
    let priced = priced
        .args(["quota", "equiv", "--json", "--samples"])
        .arg(&samples)
        .arg("--calls")
        .arg(&priced_calls)
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&priced);
    assert!(priced.status.success(), "{stdout} {stderr}");
    assert!(!stdout.contains(SENTINEL), "{stdout}");
    assert!(!stderr.contains(SENTINEL), "{stderr}");
    let doc = json_stdout(&priced);
    assert_eq!(doc["schema"], "vyane-quota-equiv-view.v1");
    assert_eq!(doc["diagnostics"]["malformed_lines"], 1);
    let provider = &doc["providers"][0];
    assert_eq!(provider["priced_segment_count"], 1);
    let segment = &provider["windows"][0]["segments"][0];
    assert_eq!(segment["estimate_status"], "priced");
    assert!(segment["api_equiv_usd"].as_f64().unwrap().is_finite());
    assert!(
        segment["implied_full_window_usd"]
            .as_f64()
            .unwrap()
            .is_finite()
    );

    let mut unknown = vyane(dir.path());
    let unknown = unknown
        .args(["quota", "equiv", "--json", "--samples"])
        .arg(&samples)
        .arg("--calls")
        .arg(&unknown_calls)
        .output()
        .unwrap();
    assert!(unknown.status.success(), "{}", output_text(&unknown).1);
    let doc = json_stdout(&unknown);
    let provider = &doc["providers"][0];
    assert_eq!(provider["priced_segment_count"], 0);
    let window = &provider["windows"][0];
    let segment = &window["segments"][0];
    assert_eq!(segment["estimate_status"], "unknown");
    assert!(segment["api_equiv_usd"].is_null());
    assert!(segment["implied_full_window_usd"].is_null());
    assert!(window["usd_median"].is_null());
    assert_ne!(segment["api_equiv_usd"], json!(0.0));
    assert_ne!(window["usd_median"], json!(0.0));
}

#[test]
fn quota_equiv_exclude_valid_rfc3339_vs_naive_rejection() {
    let dir = common::private_tempdir();
    let cutoff = DateTime::parse_from_rfc3339("2026-11-02T16:00:00+08:00")
        .unwrap()
        .timestamp_millis();
    let samples = dir.path().join("samples.jsonl");
    fs::write(
        &samples,
        format!(
            "{}\n{}\n",
            sample_line(
                "anthropic",
                "weekly",
                cutoff - 20_000,
                10.0,
                cutoff + 86_400_000
            ),
            sample_line(
                "anthropic",
                "weekly",
                cutoff - 10_000,
                30.0,
                cutoff + 86_400_000
            ),
        ),
    )
    .unwrap();

    let mut excluded = vyane(dir.path());
    let excluded = excluded
        .args([
            "quota",
            "equiv",
            "--json",
            "--exclude",
            "anthropic=2026-11-02T16:00:00+08:00",
            "--samples",
        ])
        .arg(&samples)
        .output()
        .unwrap();
    assert!(excluded.status.success(), "{}", output_text(&excluded).1);
    let doc = json_stdout(&excluded);
    assert_eq!(doc["schema"], "vyane-quota-equiv-view.v1");
    let window = &doc["providers"][0]["windows"][0];
    assert_eq!(window["excluded_until_ms"], json!(cutoff));
    assert!(window["segments"].as_array().unwrap().is_empty());

    let mut none = vyane(dir.path());
    let none = none
        .args(["quota", "equiv", "--json", "--exclude", "none", "--samples"])
        .arg(&samples)
        .output()
        .unwrap();
    assert!(none.status.success(), "{}", output_text(&none).1);
    let doc = json_stdout(&none);
    assert!(
        !doc["providers"][0]["windows"][0]["segments"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let mut naive = vyane(dir.path());
    let naive = naive
        .args(["quota", "equiv", "--samples"])
        .arg(&samples)
        .args(["--exclude", "anthropic=2026-11-02T16:00:00"])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&naive);
    assert_eq!(naive.status.code(), Some(2), "{stdout} {stderr}");
    assert!(!stdout.contains("2026-11-02T16:00:00"), "{stdout}");
    assert!(!stderr.contains("2026-11-02T16:00:00"), "{stderr}");
    assert!(!stderr.contains("anthropic="), "{stderr}");
}

fn sample_line(provider: &str, window: &str, at_ms: i64, used_pct: f64, reset_ms: i64) -> String {
    format!(
        r#"{{"generated_at_ms":{at_ms},"provider":"{provider}","window_id":"{window}","used_pct":{used_pct},"resets_at_ms":{reset_ms}}}"#
    )
}

fn fee_entry<'a>(doc: &'a Value, id: &str) -> &'a Value {
    let rows = doc["records"]
        .as_array()
        .or_else(|| doc["rows"].as_array())
        .unwrap_or_else(|| panic!("fee view has no records or rows: {doc}"));
    rows.iter()
        .find(|row| row["id"] == id)
        .unwrap_or_else(|| panic!("missing fee {id} in {doc}"))
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        let (stdout, stderr) = output_text(output);
        panic!("json: {err}; stdout={stdout}; stderr={stderr}");
    })
}

#[cfg(unix)]
fn assert_symlink_or_junction_rejected(dir: &Path, target: &Path) {
    let link = dir.join("fee-link.json");
    std::os::unix::fs::symlink(target, &link).unwrap();
    assert_fee_path_rejected(&link);
}

#[cfg(windows)]
fn assert_symlink_or_junction_rejected(dir: &Path, target: &Path) {
    let link = dir.join("fee-link.json");
    match std::os::windows::fs::symlink_file(target, &link) {
        Ok(()) => assert_fee_path_rejected(&link),
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                || err.raw_os_error() == Some(1314) =>
        {
            let junction = dir.join("fee-junction");
            if plant_directory_junction(dir, target, &junction) {
                assert_fee_path_rejected(&junction);
            }
        }
        Err(err) => panic!("symlink_file failed: {err}"),
    }
}

fn assert_fee_path_rejected(path: &Path) {
    let mut command = vyane(path.parent().unwrap());
    let output = command
        .args(["quota", "fee", "--file"])
        .arg(path)
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&output);
    assert_eq!(
        output.status.code(),
        Some(2),
        "linked fee path must be rejected; stdout={stdout} stderr={stderr}"
    );
}

#[cfg(windows)]
fn plant_directory_junction(dir: &Path, target_file: &Path, junction: &Path) -> bool {
    let real_dir = dir.join("real-fee-dir");
    if fs::create_dir(&real_dir).is_err() {
        return false;
    }
    if fs::copy(target_file, real_dir.join("fee.json")).is_err() {
        return false;
    }
    std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(junction)
        .arg(&real_dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
