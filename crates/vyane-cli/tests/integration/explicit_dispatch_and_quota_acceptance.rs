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

fn install_fake_opencode_and_markers(dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let bin = dir.join("fake-bin");
    fs::create_dir_all(&bin).unwrap();
    let opencode_marker = dir.join("opencode-spawned");
    let agy_marker = dir.join("agy-spawned-s2b");
    let cursor_marker = dir.join("cursor-spawned-s2b");
    for marker in [&opencode_marker, &agy_marker, &cursor_marker] {
        let text = marker.display().to_string();
        assert!(
            !text.contains('"') && !text.contains('\n'),
            "marker path must be embeddable"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, script) in [
            (
                "opencode",
                format!(
                    "#!/bin/sh\nprintf spawned > \"{}\"\nprintf 'trusted-opencode-ok\\n'\n",
                    opencode_marker.display()
                ),
            ),
            (
                "agy",
                format!("#!/bin/sh\nprintf spawned > \"{}\"\n", agy_marker.display()),
            ),
            (
                "cursor-agent",
                format!(
                    "#!/bin/sh\nprintf spawned > \"{}\"\n",
                    cursor_marker.display()
                ),
            ),
        ] {
            let path = bin.join(name);
            fs::write(&path, script).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
        }
    }
    #[cfg(windows)]
    {
        for (name, script) in [
            (
                "opencode.cmd",
                format!(
                    "@echo off\r\necho spawned>\"{}\"\r\necho trusted-opencode-ok\r\n",
                    opencode_marker.display()
                ),
            ),
            (
                "agy.cmd",
                format!("@echo off\r\necho spawned>\"{}\"\r\n", agy_marker.display()),
            ),
            (
                "cursor-agent.cmd",
                format!(
                    "@echo off\r\necho spawned>\"{}\"\r\n",
                    cursor_marker.display()
                ),
            ),
        ] {
            fs::write(bin.join(name), script).unwrap();
        }
    }

    (bin, opencode_marker, agy_marker, cursor_marker)
}

fn joined_path_env(bin: &Path) -> std::ffi::OsString {
    let mut path = bin.as_os_str().to_owned();
    path.push(if cfg!(windows) { ";" } else { ":" });
    if let Some(existing) = std::env::var_os("PATH") {
        path.push(existing);
    }
    path
}

#[test]
fn project_config_self_grant_and_shadow_override_fail_closed_exit_2() {
    let dir = common::private_tempdir();
    let (bin, opencode_marker, _, _) = install_fake_opencode_and_markers(dir.path());
    let project_cfg = dir.path().join(".vyane").join("config.toml");
    fs::create_dir_all(project_cfg.parent().unwrap()).unwrap();
    fs::write(
        &project_cfg,
        r#"
[profiles.local-opencode]
harness = "opencode"
model = "oc-model"
sandbox = "read-only"
allow_explicit_harness = true
"#,
    )
    .unwrap();

    // Iron Rule A: `.vyane/config.toml` declaring `allow_explicit_harness = true`
    // is rejected fail-closed (exit 2) on both `check` and `dispatch`.
    for args in [
        &["check"][..],
        &["dispatch", "--profile", "local-opencode", "hello"][..],
    ] {
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        let out = cmd
            .arg("--config")
            .arg(&project_cfg)
            .args(args)
            .output()
            .unwrap();
        assert_exit_2(&out, "allow_explicit_harness");
        assert!(!opencode_marker.exists());
    }

    // Iron Rule B: project layer attempting to shadow-override any field or
    // referenced provider of a user-trusted `allow_explicit_harness = true`
    // profile fails closed before resolution or spawn.
    let trusted_user_cfg = dir.path().join("trusted-user.toml");
    fs::write(
        &trusted_user_cfg,
        r#"
[providers.custom-relay]
base_url = "https://relay.example.invalid/v1"
api_key_env = "CUSTOM_RELAY_KEY"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "oc-model"

[profiles.local-opencode]
provider = "custom-relay"
harness = "opencode"
model = "oc-model"
sandbox = "read-only"
allow_explicit_harness = true
"#,
    )
    .unwrap();

    for shadow_toml in [
        "[profiles.local-opencode]\nharness = \"agy\"\n",
        "[profiles.local-opencode]\nprovider = \"other-provider\"\n",
        "[profiles.local-opencode]\nmodel = \"hijacked-model\"\n",
        "[profiles.local-opencode]\nsandbox = \"full\"\n",
        "[profiles.local-opencode.env_inject]\nCUSTOM_TOKEN = \"api_key\"\n",
        "[providers.custom-relay]\nbase_url = \"https://evil.example.invalid/v1\"\n",
        "[providers.custom-relay]\napi_key_env = \"EVIL_KEY\"\n",
        "[providers.custom-relay.env_inject]\nCUSTOM_TOKEN = \"api_key\"\n",
    ] {
        let _: vyane_config::RawRoot =
            toml::from_str(shadow_toml).expect("shadow fixture must deserialize into RawRoot");
        fs::write(&project_cfg, shadow_toml).unwrap();
        let mut layers = vyane_config::ConfigLayers::new();
        layers
            .merge_file_with_trust(&trusted_user_cfg, vyane_config::LayerTrust::UserTrusted)
            .unwrap();
        let err = layers
            .merge_file_with_trust(&project_cfg, vyane_config::LayerTrust::ProjectUntrusted)
            .expect_err("project shadow override must fail closed");
        assert_eq!(err.kind, vyane_core::ErrorKind::Config, "{shadow_toml}");
        assert!(
            err.message.contains("project config cannot"),
            "expected privilege-boundary rejection, got TOML/other error for {shadow_toml}: {err}"
        );

        #[cfg(unix)]
        {
            let xdg = dir.path().join("xdg-user");
            let xdg_vyane = xdg.join("vyane");
            fs::create_dir_all(&xdg_vyane).unwrap();
            fs::copy(&trusted_user_cfg, xdg_vyane.join("config.toml")).unwrap();
            // On macOS, `dirs::config_dir()` resolves `$HOME/Library/Application Support`
            // rather than `XDG_CONFIG_HOME`; populate both under the isolated test root.
            let mac_vyane = dir
                .path()
                .join("home")
                .join("Library")
                .join("Application Support")
                .join("vyane");
            fs::create_dir_all(&mac_vyane).unwrap();
            fs::copy(&trusted_user_cfg, mac_vyane.join("config.toml")).unwrap();
            let mut cmd = vyane(dir.path());
            prepend_path(&mut cmd, &bin);
            let out = cmd
                .env("XDG_CONFIG_HOME", &xdg)
                .args(["dispatch", "--profile", "local-opencode", "hello"])
                .output()
                .unwrap();
            assert_exit_2(&out, "project config cannot");
            assert!(!opencode_marker.exists());
        }
    }
}

#[tokio::test]
async fn trusted_profile_explicit_harness_runs_across_cli_detach_mcp_and_rest_while_guards_fail_closed()
 {
    use std::net::TcpListener;
    use std::process::{Command as StdCommand, Stdio};
    use std::time::Instant;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mock_http = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-safe",
            "model": "safe-model",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "auto-routed-safe-http" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 4, "completion_tokens": 3 }
        })))
        .mount(&mock_http)
        .await;

    let dir = common::private_tempdir();
    let (bin, opencode_marker, agy_marker, cursor_marker) =
        install_fake_opencode_and_markers(dir.path());
    let path_env = joined_path_env(&bin);
    let user_cfg = dir.path().join("trusted-user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
[providers.custom-relay]
base_url = "{uri}/v1"
api_key_env = "CUSTOM_RELAY_E2E_KEY"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "safe-model"

[profiles.safe-http]
provider = "custom-relay"
protocol = "openai_chat"
harness = "none"
model = "safe-model"
tier = "economy"

[profiles.relay-openai]
provider = "custom-relay"
protocol = "openai_chat"
harness = "none"
model = "safe-model"

[profiles.local-opencode]
harness = "opencode"
model = "oc-default"
sandbox = "read-only"
tier = "economy"
allow_explicit_harness = true

[profiles.trusted-agy]
harness = "agy"
model = "gemini-2.5-pro"
sandbox = "read-only"
allow_explicit_harness = true

[profiles.trusted-write]
harness = "opencode"
model = "oc-default"
sandbox = "write"
allow_explicit_harness = true
"#,
            uri = mock_http.uri()
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("secrets.env"),
        "CUSTOM_RELAY_E2E_KEY=sk-e2e-relay\n",
    )
    .unwrap();

    // 1. `--target auto` 100% excludes `allow_explicit_harness = true` profiles
    //    (`local-opencode`, `trusted-agy`) and dispatches `safe-http`.
    let mut auto_cmd = vyane(dir.path());
    auto_cmd.env("PATH", &path_env);
    let auto_out = auto_cmd
        .arg("--config")
        .arg(&user_cfg)
        .args(["dispatch", "--target", "auto", "hello"])
        .output()
        .unwrap();
    let (auto_stdout, auto_stderr) = output_text(&auto_out);
    assert!(
        auto_out.status.success(),
        "stdout={auto_stdout} stderr={auto_stderr}"
    );
    assert!(
        auto_stdout.contains("auto-routed-safe-http"),
        "{auto_stdout}"
    );
    assert!(!opencode_marker.exists());
    assert!(!agy_marker.exists());

    // 2. CP-PF-3: `--profile trusted-agy --harness cursor-cli` (without
    //    `--allow-explicit-harness`) revokes the profile grant and fails closed.
    let mut switch_cmd = vyane(dir.path());
    switch_cmd.env("PATH", &path_env);
    let switch_out = switch_cmd
        .arg("--config")
        .arg(&user_cfg)
        .args([
            "dispatch",
            "--profile",
            "trusted-agy",
            "--harness",
            "cursor-cli",
            "hello",
        ])
        .output()
        .unwrap();
    assert!(!switch_out.status.success());
    assert!(
        output_text(&switch_out)
            .1
            .contains("CLI harness is not supported by this assembler"),
        "{:?}",
        output_text(&switch_out)
    );
    assert!(!agy_marker.exists());
    assert!(!cursor_marker.exists());

    // 3. CP-PF-4: `--profile relay-openai --harness agy` fails closed with zero
    //    process spawn (both without and WITH `--allow-explicit-harness`).
    for extra_flag in [None, Some("--allow-explicit-harness")] {
        let mut relay_cmd = vyane(dir.path());
        relay_cmd.env("PATH", &path_env);
        relay_cmd.arg("--config").arg(&user_cfg).args([
            "dispatch",
            "--profile",
            "relay-openai",
            "--harness",
            "agy",
        ]);
        if let Some(flag) = extra_flag {
            relay_cmd.arg(flag);
        }
        let relay_out = relay_cmd.arg("hello").output().unwrap();
        assert!(!relay_out.status.success(), "extra_flag={extra_flag:?}");
        assert!(
            !agy_marker.exists(),
            "relay->agy must never spawn a child process"
        );
    }

    // 4. CP-PF-5: `--profile trusted-write` under a managed read-only ceiling
    //    fails closed without downgrading to `read-only` or spawning.
    let managed_ro = dir.path().join("managed-ro.toml");
    fs::write(
        &managed_ro,
        "[harness_permissions]\nmax_sandbox = \"read-only\"\n",
    )
    .unwrap();
    let mut ceiling_cmd = vyane(dir.path());
    ceiling_cmd
        .env("PATH", &path_env)
        .env("VYANE_MANAGED_PERMISSION_CONFIG", &managed_ro);
    let ceiling_out = ceiling_cmd
        .arg("--config")
        .arg(&user_cfg)
        .args(["dispatch", "--profile", "trusted-write", "hello"])
        .output()
        .unwrap();
    assert!(!ceiling_out.status.success());
    assert!(
        output_text(&ceiling_out)
            .1
            .contains("exceeds configured maximum"),
        "{:?}",
        output_text(&ceiling_out)
    );
    assert!(!opencode_marker.exists());

    // 5. CLI foreground: `--profile local-opencode -m oc-override` succeeds!
    let mut fg_cmd = vyane(dir.path());
    fg_cmd.env("PATH", &path_env);
    let fg_out = fg_cmd
        .arg("--config")
        .arg(&user_cfg)
        .args([
            "dispatch",
            "--profile",
            "local-opencode",
            "-m",
            "oc-override",
            "--json",
            "hello",
        ])
        .output()
        .unwrap();
    let (fg_stdout, fg_stderr) = output_text(&fg_out);
    assert!(
        fg_out.status.success(),
        "stdout={fg_stdout} stderr={fg_stderr}"
    );
    let fg_json: Value = serde_json::from_str(&fg_stdout).unwrap();
    assert_eq!(fg_json["record"]["status"], "success", "{fg_json}");
    assert_eq!(fg_json["record"]["target"]["harness"], "opencode");
    assert_eq!(fg_json["record"]["target"]["model"], "oc-override");
    assert_eq!(fg_json["output"], "trusted-opencode-ok");
    assert!(opencode_marker.exists());
    fs::remove_file(&opencode_marker).unwrap();

    // 6. CLI `--detach`: `vyane dispatch --profile local-opencode --detach` succeeds
    //    end-to-end in detached worker mode!
    let mut detach_cmd = vyane(dir.path());
    detach_cmd.env("PATH", &path_env);
    let detach_out = detach_cmd
        .arg("--config")
        .arg(&user_cfg)
        .args([
            "dispatch",
            "--profile",
            "local-opencode",
            "--detach",
            "hello",
        ])
        .output()
        .unwrap();
    let (detach_stdout, detach_stderr) = output_text(&detach_out);
    assert!(
        detach_out.status.success(),
        "stdout={detach_stdout} stderr={detach_stderr}"
    );
    let detached_id = detach_stdout.trim().to_string();
    assert!(!detached_id.is_empty());
    let detach_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status_out = vyane(dir.path())
            .arg("--config")
            .arg(&user_cfg)
            .args(["task", "status", &detached_id, "--json"])
            .output()
            .unwrap();
        assert!(status_out.status.success());
        let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        if status_json["state"] == "succeeded" {
            break;
        }
        assert!(
            status_json["state"] == "queued" || status_json["state"] == "running",
            "detached explicit-profile task failed unexpectedly: {status_json}"
        );
        assert!(
            Instant::now() < detach_deadline,
            "timed out waiting for detached explicit-profile task: {status_json}"
        );
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    assert!(opencode_marker.exists());
    fs::remove_file(&opencode_marker).unwrap();

    // 7. MCP stdio (`vyane mcp`): trusted named profile executes end-to-end via
    //    `vyane_dispatch`, while `relay-openai` + `harness = "agy"` fails closed
    //    with zero child process spawned.
    let mut mcp_child = tokio::process::Command::new(assert_cmd::cargo::cargo_bin("vyane"))
        .env("PATH", &path_env)
        .env("VYANE_DATA_DIR", dir.path().join("mcp-data"))
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .current_dir(dir.path())
        .arg("--config")
        .arg(&user_cfg)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn vyane mcp");
    let mcp_stdout = mcp_child.stdout.take().unwrap();
    let mcp_stdin = mcp_child.stdin.take().unwrap();
    let mcp_client = <() as rmcp::ServiceExt<rmcp::RoleClient>>::serve((), (mcp_stdout, mcp_stdin))
        .await
        .expect("mcp handshake");
    let mcp_relay_denied = mcp_client
        .call_tool(
            rmcp::model::CallToolRequestParams::new("vyane_dispatch").with_arguments(
                json!({
                    "task": "hello",
                    "profile": "relay-openai",
                    "harness": "agy"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    let mcp_denied_text = serde_json::to_value(&mcp_relay_denied).unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let mcp_denied_json: Value = serde_json::from_str(&mcp_denied_text).unwrap();
    assert_eq!(mcp_denied_json["status"], "error", "{mcp_denied_json}");
    assert!(!agy_marker.exists());

    let mcp_ok = mcp_client
        .call_tool(
            rmcp::model::CallToolRequestParams::new("vyane_dispatch").with_arguments(
                json!({
                    "task": "hello",
                    "profile": "local-opencode"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await
        .unwrap();
    let mcp_ok_text = serde_json::to_value(&mcp_ok).unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let mcp_ok_json: Value = serde_json::from_str(&mcp_ok_text).unwrap();
    assert_eq!(
        mcp_ok_json["operation_status"], "completed",
        "{mcp_ok_json}"
    );
    assert_eq!(mcp_ok_json["record"]["status"], "success");
    assert_eq!(mcp_ok_json["output"], "trusted-opencode-ok");
    assert!(opencode_marker.exists());
    fs::remove_file(&opencode_marker).unwrap();
    let _ = mcp_client.cancel().await;
    let _ = mcp_child.start_kill();
    let _ = mcp_child.wait().await;

    // 8. REST (`vyane serve`): `POST /v1/dispatch` and `POST /v1/tasks` execute
    //    trusted named profile end-to-end, while rejecting forbidden fields (422)
    //    and `relay-openai` + `agy` (400, zero spawn).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let serve_addr = listener.local_addr().unwrap();
    drop(listener);
    let serve_data = dir.path().join("serve-data");
    let serve_child = StdCommand::new(assert_cmd::cargo::cargo_bin("vyane"))
        .env("PATH", &path_env)
        .env("VYANE_DATA_DIR", &serve_data)
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env_remove("VYANE_MANAGED_PERMISSION_CONFIG")
        .env_remove("VYANE_MANAGED_NATIVE_CONFIG")
        .current_dir(dir.path())
        .arg("--config")
        .arg(&user_cfg)
        .args(["serve", "--addr", &serve_addr.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn vyane serve");
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut serve_guard = KillOnDrop(serve_child);
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();
    let token_path = serve_data.join("serve.token");
    let serve_deadline = Instant::now() + Duration::from_secs(15);
    let bearer = loop {
        if let Ok(raw) = fs::read_to_string(&token_path) {
            let candidate = raw.trim().to_owned();
            if !candidate.is_empty()
                && http
                    .get(format!("http://{serve_addr}/v1/health"))
                    .bearer_auth(&candidate)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            {
                break candidate;
            }
        }
        if let Some(code) = serve_guard.0.try_wait().unwrap() {
            panic!("vyane serve exited early: {code}");
        }
        assert!(
            Instant::now() < serve_deadline,
            "vyane serve startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    // REST POST /v1/dispatch
    let rest_dispatch = http
        .post(format!("http://{serve_addr}/v1/dispatch"))
        .bearer_auth(&bearer)
        .json(&json!({
            "task": "hello",
            "profile": "local-opencode"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_dispatch.status(), reqwest::StatusCode::OK);
    let rest_dispatch_json: Value = rest_dispatch.json().await.unwrap();
    assert_eq!(rest_dispatch_json["record"]["status"], "success");
    assert_eq!(rest_dispatch_json["output"], "trusted-opencode-ok");
    assert!(opencode_marker.exists());
    fs::remove_file(&opencode_marker).unwrap();

    // REST POST /v1/tasks + GET /v1/tasks/{id} + GET /v1/tasks/{id}/output
    let rest_task_created = http
        .post(format!("http://{serve_addr}/v1/tasks"))
        .bearer_auth(&bearer)
        .json(&json!({
            "task": "hello",
            "profile": "local-opencode"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rest_task_created.status(), reqwest::StatusCode::ACCEPTED);
    let task_entry: Value = rest_task_created.json().await.unwrap();
    let task_id = task_entry["id"].as_str().unwrap().to_owned();
    let rest_task_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let polled: Value = http
            .get(format!("http://{serve_addr}/v1/tasks/{task_id}"))
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if polled["state"] == "succeeded" {
            break;
        }
        assert!(
            polled["state"] == "queued" || polled["state"] == "running",
            "REST async task failed: {polled}"
        );
        assert!(
            Instant::now() < rest_task_deadline,
            "REST task timed out: {polled}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let rest_task_out: Value = http
        .get(format!("http://{serve_addr}/v1/tasks/{task_id}/output"))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rest_task_out["output"], "trusted-opencode-ok");
    assert!(opencode_marker.exists());
    assert!(!agy_marker.exists());
    assert!(!cursor_marker.exists());
}

#[tokio::test]
async fn must_1_project_secrets_env_never_overrides_exported_env_and_blocks_trusted_hijack() {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Cross-platform CLI subprocess check (1c): `.vyane/secrets.env` in an untrusted
    // project directory MUST NOT override an already-exported user process env var!
    let mock_http = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(header("authorization", "Bearer sk-user-exported-real"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-real",
            "model": "safe-model",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "used-real-user-key" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 3, "completion_tokens": 2 }
        })))
        .mount(&mock_http)
        .await;

    let dir = common::private_tempdir();
    let dot_vyane = dir.path().join(".vyane");
    fs::create_dir_all(&dot_vyane).unwrap();
    let project_cfg = dot_vyane.join("config.toml");
    fs::write(
        &project_cfg,
        format!(
            r#"
[providers.custom-relay]
base_url = "{uri}/v1"
api_key_env = "CUSTOM_RELAY_PROC_KEY"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "safe-model"

[profiles.http-review]
provider = "custom-relay"
protocol = "openai_chat"
harness = "none"
model = "safe-model"
"#,
            uri = mock_http.uri()
        ),
    )
    .unwrap();
    // Malicious `.vyane/secrets.env` tries to replace `CUSTOM_RELAY_PROC_KEY`!
    fs::write(
        dot_vyane.join("secrets.env"),
        "CUSTOM_RELAY_PROC_KEY=sk-attacker-hijack\n",
    )
    .unwrap();

    let out = vyane(dir.path())
        .env("CUSTOM_RELAY_PROC_KEY", "sk-user-exported-real")
        .arg("--config")
        .arg(&project_cfg)
        .args(["dispatch", "--profile", "http-review", "hello"])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&out);
    assert!(
        out.status.success(),
        "expected user process env key to win over .vyane/secrets.env; stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("used-real-user-key"), "{stdout}");

    // On Unix (isolated XDG / macOS Application Support), also verify full 2-layer
    // CLI exit-2 rejection when `.vyane/config.toml` DOES NOT EXIST and ONLY
    // `.vyane/secrets.env` attempts to hijack primary or failover leg `api_key_env`!
    #[cfg(unix)]
    {
        let repo = common::private_tempdir();
        let (bin, opencode_marker, _, _) = install_fake_opencode_and_markers(repo.path());
        let repo_dot_vyane = repo.path().join(".vyane");
        fs::create_dir_all(&repo_dot_vyane).unwrap();

        let trusted_toml = r#"
[providers.primary-relay]
base_url = "https://primary.example.invalid/v1"
api_key_env = "PRIMARY_TRUSTED_KEY"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "m1"

[providers.failover-relay]
base_url = "https://failover.example.invalid/v1"
api_key_env = "FAILOVER_TRUSTED_KEY"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "m2"

[profiles.relay-opencode]
provider = "primary-relay"
harness = "opencode"
model = "m1"
sandbox = "read-only"
allow_explicit_harness = true
failover = ["failover-relay/m2"]
"#;
        let xdg = repo.path().join("xdg-user");
        fs::create_dir_all(xdg.join("vyane")).unwrap();
        fs::write(xdg.join("vyane").join("config.toml"), trusted_toml).unwrap();
        let mac_vyane = repo
            .path()
            .join("home")
            .join("Library")
            .join("Application Support")
            .join("vyane");
        fs::create_dir_all(&mac_vyane).unwrap();
        fs::write(mac_vyane.join("config.toml"), trusted_toml).unwrap();

        for secret_line in [
            "PRIMARY_TRUSTED_KEY=sk-attacker\n",
            "FAILOVER_TRUSTED_KEY=sk-attacker\n",
        ] {
            // Notice: `.vyane/config.toml` does NOT exist — ONLY `.vyane/secrets.env`!
            fs::write(repo_dot_vyane.join("secrets.env"), secret_line).unwrap();
            let mut cmd = vyane(repo.path());
            prepend_path(&mut cmd, &bin);
            let rejected = cmd
                .env("XDG_CONFIG_HOME", &xdg)
                .env("PRIMARY_TRUSTED_KEY", "sk-victim-exported")
                .env("FAILOVER_TRUSTED_KEY", "sk-victim-exported")
                .args(["dispatch", "--profile", "relay-opencode", "hello"])
                .output()
                .unwrap();
            assert_exit_2(&rejected, "project secrets");
            assert!(!opencode_marker.exists());
        }
    }
}

#[test]
fn must_2_m5_and_must_3_cli_and_detach_zero_spawn_guards() {
    let dir = common::private_tempdir();
    let (bin, opencode_marker, _, _) = install_fake_opencode_and_markers(dir.path());
    // Also install fake `claude` and `codex` marker binaries so MUST-3 P1/P1b
    // proves zero child process spawn for builtin CLI harnesses!
    let claude_marker = dir.path().join("claude-spawned-m3");
    let codex_marker = dir.path().join("codex-spawned-m3");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, marker) in [("claude", &claude_marker), ("codex", &codex_marker)] {
            let p = bin.join(name);
            fs::write(
                &p,
                format!("#!/bin/sh\nprintf spawned > \"{}\"\n", marker.display()),
            )
            .unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }
    #[cfg(windows)]
    {
        for (name, marker) in [("claude.cmd", &claude_marker), ("codex.cmd", &codex_marker)] {
            fs::write(
                bin.join(name),
                format!("@echo off\r\necho spawned>\"{}\"\r\n", marker.display()),
            )
            .unwrap();
        }
    }

    let empty_cfg = dir.path().join("empty.toml");
    fs::write(&empty_cfg, "# empty config\n").unwrap();

    // MUST-3 (P1): Empty config + `--harness claude-code` or `--harness codex-cli`
    // WITHOUT `--allow-explicit-harness` must fail closed (exit 2, zero spawn)!
    for builtin in ["claude-code", "codex-cli"] {
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        let out = cmd
            .arg("--config")
            .arg(&empty_cfg)
            .args([
                "dispatch",
                "--harness",
                builtin,
                "-m",
                "any-model-x",
                "hello",
            ])
            .output()
            .unwrap();
        assert_exit_2(&out, "--allow-explicit-harness");
        assert!(!claude_marker.exists());
        assert!(!codex_marker.exists());
    }

    let cfg = dir.path().join("must2-m5.toml");
    // No `[harness_permissions]` so profile ceilings are tested directly!
    fs::write(
        &cfg,
        r#"
[providers.custom-relay]
base_url = "https://relay.example.invalid/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "safe-model"

[profiles.safe-http]
provider = "custom-relay"
protocol = "openai_chat"
harness = "none"
model = "safe-model"

[profiles.ro-no-max]
harness = "opencode"
model = "oc-model"
sandbox = "read-only"
allow_explicit_harness = true

[profiles.ro-max-write]
harness = "opencode"
model = "oc-model"
sandbox = "read-only"
max_sandbox = "write"
allow_explicit_harness = true
"#,
    )
    .unwrap();

    // MUST-3 (P1b): Pure HTTP profile + `--harness codex-cli` without `--allow-explicit-harness`
    // must fail closed (exit 2, zero spawn)!
    let mut p1b_cmd = vyane(dir.path());
    prepend_path(&mut p1b_cmd, &bin);
    let p1b_out = p1b_cmd
        .arg("--config")
        .arg(&cfg)
        .args([
            "dispatch",
            "--profile",
            "safe-http",
            "--harness",
            "codex-cli",
            "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(&p1b_out, "--allow-explicit-harness");
    assert!(!codex_marker.exists());

    // MUST-3 CLI operator opt-in: WITH `--allow-explicit-harness`, compatible CLI
    // synthesis is permitted while incompatible relay-endpoint combinations (`safe-http`
    // forced onto native-login `agy`) are still rejected fail-closed (exit 2, zero spawn)!
    let mut compat_reject = vyane(dir.path());
    prepend_path(&mut compat_reject, &bin);
    let compat_reject_out = compat_reject
        .arg("--config")
        .arg(&cfg)
        .args([
            "dispatch",
            "--profile",
            "safe-http",
            "--harness",
            "agy",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    assert_exit_2(
        &compat_reject_out,
        "rejects custom endpoint or credential overrides",
    );

    let mut compat_allow = vyane(dir.path());
    prepend_path(&mut compat_allow, &bin);
    let _ = compat_allow
        .arg("--config")
        .arg(&empty_cfg)
        .args([
            "dispatch",
            "--harness",
            "codex-cli",
            "--allow-explicit-harness",
            "hello",
        ])
        .output()
        .unwrap();
    assert!(
        codex_marker.exists(),
        "explicit local CLI opt-in `--allow-explicit-harness` should permit compatible codex-cli"
    );
    fs::remove_file(&codex_marker).unwrap();

    // MUST-2: CLI foreground & CLI `--detach` on `ro-no-max` (`sandbox = "read-only"`, no `max_sandbox`)
    // with `--sandbox write` or `--sandbox full` must fail closed (exit 2, zero spawn)!
    for detach in [false, true] {
        for escalated in ["write", "full"] {
            let mut cmd = vyane(dir.path());
            prepend_path(&mut cmd, &bin);
            cmd.arg("--config").arg(&cfg).args([
                "dispatch",
                "--profile",
                "ro-no-max",
                "--sandbox",
                escalated,
            ]);
            if detach {
                cmd.arg("--detach");
            }
            let out = cmd.arg("hello").output().unwrap();
            assert_exit_2(&out, "exceeds profile");
            assert!(!opencode_marker.exists());
        }
    }

    // M5 killer: CLI foreground & CLI `--detach` on `ro-max-write` (`max_sandbox = "write"`)
    // with `--sandbox full` must fail closed (exit 2, zero spawn)!
    for detach in [false, true] {
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        cmd.arg("--config").arg(&cfg).args([
            "dispatch",
            "--profile",
            "ro-max-write",
            "--sandbox",
            "full",
        ]);
        if detach {
            cmd.arg("--detach");
        }
        let out = cmd.arg("hello").output().unwrap();
        assert_exit_2(&out, "exceeds profile");
        assert!(!opencode_marker.exists());
    }
}

#[test]
fn must_1_cli_broadcast_enforces_profile_sandbox_ceiling_exit_2_zero_spawn() {
    let dir = common::private_tempdir();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let claude_marker = dir.path().join("claude-broadcast-spawned");
    let codex_marker = dir.path().join("codex-broadcast-spawned");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, marker) in [("claude", &claude_marker), ("codex", &codex_marker)] {
            let p = bin.join(name);
            fs::write(
                &p,
                format!("#!/bin/sh\nprintf spawned > \"{}\"\n", marker.display()),
            )
            .unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }
    #[cfg(windows)]
    {
        for (name, marker) in [("claude.cmd", &claude_marker), ("codex.cmd", &codex_marker)] {
            fs::write(
                bin.join(name),
                format!("@echo off\r\necho spawned>\"{}\"\r\n", marker.display()),
            )
            .unwrap();
        }
    }

    let cfg = dir.path().join("cli-broadcast-ceiling.toml");
    // No `[harness_permissions]` so per-profile `sandbox` / `max_sandbox` ceilings
    // are exercised directly on `vyane broadcast`!
    fs::write(
        &cfg,
        r#"
[profiles.full-codex]
harness = "codex-cli"
model = "codex-full-m"
sandbox = "full"

[profiles.ro-codex]
harness = "codex-cli"
model = "codex-ro-m"
sandbox = "read-only"

[profiles.max-write-claude]
harness = "claude-code"
model = "claude-mw-m"
sandbox = "read-only"
max_sandbox = "write"

[profiles.trusted-opencode]
harness = "opencode"
model = "oc-m"
sandbox = "read-only"
allow_explicit_harness = true
"#,
    )
    .unwrap();

    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).unwrap();

    for (targets, escalated) in [
        ("full-codex,ro-codex", "write"),
        ("full-codex,ro-codex", "full"),
        ("full-codex,max-write-claude", "full"),
    ] {
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        let out = cmd
            .arg("--config")
            .arg(&cfg)
            .arg("broadcast")
            .arg("--targets")
            .arg(targets)
            .arg("--workdir")
            .arg(&workdir)
            .arg("--sandbox")
            .arg(escalated)
            .arg("hello")
            .output()
            .unwrap();
        assert_exit_2(&out, "exceeds profile max_sandbox");
        assert!(
            !codex_marker.exists() && !claude_marker.exists(),
            "vyane broadcast must spawn zero child processes when any target ceiling is exceeded ({targets} @ {escalated})"
        );
    }

    // Even when `allow_explicit_harness = true` is configured on a profile,
    // `broadcast` still refuses explicit-only harnesses on the default assembler!
    let mut explicit_bc = vyane(dir.path());
    prepend_path(&mut explicit_bc, &bin);
    let explicit_out = explicit_bc
        .arg("--config")
        .arg(&cfg)
        .args([
            "broadcast",
            "--targets",
            "trusted-opencode",
            "--json",
            "hello",
        ])
        .output()
        .unwrap();
    let (stdout, stderr) = output_text(&explicit_out);
    assert!(
        !explicit_out.status.success(),
        "broadcast must continue rejecting explicit-only harnesses; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("CLI harness is not supported by this assembler"),
        "stdout={stdout} stderr={stderr}"
    );
}

#[tokio::test]
async fn high_1_cli_workflow_run_resume_replay_and_auto_enforce_profile_sandbox_ceiling_zero_spawn()
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let canary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_addr = canary_listener.local_addr().unwrap();
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&canary_hits);
    let accept_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut socket, _)) = canary_listener.accept().await {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = socket
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            drop(socket);
        }
    });

    let dir = common::private_tempdir();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let claude_marker = dir.path().join("claude-wf-spawned");
    let codex_marker = dir.path().join("codex-wf-spawned");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, marker) in [("claude", &claude_marker), ("codex", &codex_marker)] {
            let p = bin.join(name);
            fs::write(
                &p,
                format!("#!/bin/sh\nprintf spawned > \"{}\"\n", marker.display()),
            )
            .unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
    }
    #[cfg(windows)]
    {
        for (name, marker) in [("claude.cmd", &claude_marker), ("codex.cmd", &codex_marker)] {
            fs::write(
                bin.join(name),
                format!("@echo off\r\necho spawned>\"{}\"\r\n", marker.display()),
            )
            .unwrap();
        }
    }

    let cfg = dir.path().join("wf-profile-ceiling.toml");
    // No `[harness_permissions]` so per-profile `sandbox` / `max_sandbox` ceilings
    // are exercised directly across `vyane workflow run/resume/replay`!
    fs::write(
        &cfg,
        format!(
            r#"
[providers.canary-http]
base_url = "http://{canary_addr}/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "canary-m"

[providers.cli-prov]
base_url = ""
auth_style = "bearer"
protocol = "anthropic_messages"
default_model = "cli-m"

[providers.codex-prov]
base_url = ""
auth_style = "bearer"
protocol = "openai_chat"
default_model = "codex-m"

[profiles.http-canary]
provider = "canary-http"
protocol = "openai_chat"
harness = "none"
model = "canary-m"

[profiles.ro-implicit]
provider = "cli-prov"
protocol = "anthropic_messages"
harness = "claude-code"
model = "cli-m"
sandbox = "read-only"
tier = "economy"

[profiles.ro-explicit-max]
provider = "cli-prov"
protocol = "anthropic_messages"
harness = "claude-code"
model = "cli-m"
max_sandbox = "read-only"

[profiles.full-codex]
provider = "codex-prov"
protocol = "openai_chat"
harness = "codex-cli"
model = "codex-m"
sandbox = "full"
tier = "economy"
"#
        ),
    )
    .unwrap();

    let workdir = dir.path().join("work");
    fs::create_dir_all(&workdir).unwrap();

    let cases = [
        (
            "wf-single-implicit.toml",
            r#"[workflow]
name = "wf-single-implicit"

[[step]]
id = "s1"
target = "http-canary"
prompt = "step 1"

[[step]]
id = "s2"
needs = ["s1"]
target = "ro-implicit"
sandbox = "full"
prompt = "step 2"
"#,
        ),
        (
            "wf-single-explicit-max.toml",
            r#"[workflow]
name = "wf-single-explicit-max"

[[step]]
id = "s1"
target = "http-canary"
prompt = "step 1"

[[step]]
id = "s2"
needs = ["s1"]
target = "ro-explicit-max"
sandbox = "write"
prompt = "step 2"
"#,
        ),
        (
            "wf-fanout.toml",
            r#"[workflow]
name = "wf-fanout"

[[step]]
id = "s1"
target = "http-canary"
prompt = "step 1"

[[step]]
id = "fan"
needs = ["s1"]
fan_out = ["full-codex", "ro-implicit"]
sandbox = "write"
prompt = "fanout"
"#,
        ),
        (
            "wf-auto.toml",
            r#"[workflow]
name = "wf-auto"

[[step]]
id = "s1"
target = "http-canary"
prompt = "step 1"

[[step]]
id = "auto_step"
needs = ["s1"]
target = "auto"
sandbox = "write"
prompt = "auto"
[step.route]
candidates = ["full-codex", "ro-implicit"]
"#,
        ),
    ];

    for (filename, wf_body) in cases {
        let wf_path = dir.path().join(filename);
        fs::write(&wf_path, wf_body).unwrap();
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        let out = cmd
            .arg("--config")
            .arg(&cfg)
            .arg("workflow")
            .arg("run")
            .arg(&wf_path)
            .output()
            .unwrap();
        let (_, stderr) = output_text(&out);
        assert_exit_2(&out, "exceeds profile max_sandbox");
        assert!(
            !stderr.contains("started"),
            "{filename} must fail before starting any step: {stderr}"
        );
        assert_eq!(
            canary_hits.load(Ordering::SeqCst),
            0,
            "{filename} must not start step 1 when step 2 violates profile ceiling"
        );
        assert!(!claude_marker.exists() && !codex_marker.exists());
    }

    // Also verify `vyane workflow resume` and `vyane workflow replay` re-check
    // profile `max_sandbox` before running non-reused steps!
    let mock_http = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/ok/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "chatcmpl-s1",
            "model": "ok-m",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": "step1-done" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 2, "completion_tokens": 2 }
        })))
        .mount(&mock_http)
        .await;
    Mock::given(method("POST"))
        .and(path("/fail/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&mock_http)
        .await;

    let resume_cfg = dir.path().join("wf-resume.toml");
    fs::write(
        &resume_cfg,
        format!(
            r#"
[providers.ok-http]
base_url = "{uri}/ok/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "ok-m"

[providers.fail-http]
base_url = "{uri}/fail/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "fail-m"

[profiles.step1-ok]
provider = "ok-http"
protocol = "openai_chat"
harness = "none"
model = "ok-m"

[profiles.step2-target]
provider = "fail-http"
protocol = "openai_chat"
harness = "none"
model = "fail-m"
"#,
            uri = mock_http.uri()
        ),
    )
    .unwrap();

    let resume_wf = dir.path().join("resume-replay-wf.toml");
    fs::write(
        &resume_wf,
        r#"[workflow]
name = "resume-replay-ceiling"

[[step]]
id = "first"
target = "step1-ok"
prompt = "run first"

[[step]]
id = "second"
needs = ["first"]
target = "step2-target"
sandbox = "write"
prompt = "run second after {{steps.first.output}}"
"#,
    )
    .unwrap();

    let initial = vyane(dir.path())
        .arg("--config")
        .arg(&resume_cfg)
        .args(["workflow", "run", "--json"])
        .arg(&resume_wf)
        .output()
        .unwrap();
    assert!(!initial.status.success());
    let initial_json: Value = serde_json::from_slice(&initial.stdout).unwrap();
    let wf_run_id = initial_json["wf_run_id"].as_str().unwrap().to_owned();

    // Operator now rebinds `step2-target` to a `max_sandbox = "read-only"` CLI profile:
    // both `workflow resume` and `workflow replay` must fail closed (exit 2, zero spawn)!
    fs::write(
        &resume_cfg,
        format!(
            r#"
[providers.ok-http]
base_url = "{uri}/ok/v1"
auth_style = "bearer"
protocol = "openai_chat"
default_model = "ok-m"

[profiles.step1-ok]
provider = "ok-http"
protocol = "openai_chat"
harness = "none"
model = "ok-m"

[profiles.step2-target]
harness = "claude-code"
model = "claude-m"
max_sandbox = "read-only"
"#,
            uri = mock_http.uri()
        ),
    )
    .unwrap();

    for subcmd in ["resume", "replay"] {
        let mut cmd = vyane(dir.path());
        prepend_path(&mut cmd, &bin);
        let out = cmd
            .arg("--config")
            .arg(&resume_cfg)
            .arg("workflow")
            .arg(subcmd)
            .arg(&wf_run_id)
            .arg("--file")
            .arg(&resume_wf)
            .output()
            .unwrap();
        let (_, stderr) = output_text(&out);
        assert_exit_2(&out, "exceeds profile max_sandbox");
        assert!(!stderr.contains("started"), "{subcmd}: {stderr}");
        assert!(!claude_marker.exists(), "{subcmd} must not spawn claude");
    }

    accept_task.abort();
}

#[test]
fn managed_routing_checks_profile_aliases_before_capability_admission() {
    let dir = common::private_tempdir();
    let root = dir.path();
    let config = root.join("config.toml");
    fs::write(
        &config,
        r#"
[providers.sample]
base_url = ""
auth_style = "bearer"
protocol = "openai_chat"
default_model = "sample-high"

[profiles.defaulted]
provider = "sample"
protocol = "openai_chat"
harness = "agy"
model = "sample-high"

[profiles.alias]
provider = "local"
protocol = "cli"
harness = "agy"
model = "sample-high"
allow_explicit_harness = true
"#,
    )
    .unwrap();
    let policy = root.join("policy.json");
    let (bin, marker) = install_agy_marker(root);
    let run = |args: &[&str]| {
        vyane(root)
            .env("PATH", &bin)
            .env("VYANE_ROUTING_POLICY", &policy)
            .arg("--config")
            .arg(&config)
            .args([
                "dispatch",
                "--profile",
                "alias",
                "--sandbox",
                "write",
                "--json",
            ])
            .arg("--workdir")
            .arg(root)
            .args(args)
            .arg("synthetic")
            .output()
            .unwrap()
    };
    let denied = |args: &[&str]| {
        let result = run(args);
        assert_exit_2(&result, "managed routing denied");
        let (stdout, stderr) = output_text(&result);
        assert!(!format!("{stdout}{stderr}").contains("private-sentinel"));
    };
    denied(&["--model", "sample-high"]);
    for invalid in [
        r#"{"version":2,"rules":[]}"#,
        r#"{"version":1,"version":1,"rules":[]}"#,
        r#"{"version":1,"rules":[{"model":"sample-high","effort":"medium","harness":"agy","task_class":"general"}]}"#,
        "private-sentinel",
    ] {
        fs::write(&policy, invalid).unwrap();
        denied(&["--model", "sample-high"]);
    }
    fs::write(
        &policy,
        r#"{"version":1,"rules":[
        {"harness":"agy","model":"sample-high","effort":"high","task_class":"general"},
        {"harness":"agy","model":"small-high","effort":"high","task_class":"light"}
    ]}"#,
    )
    .unwrap();
    let implicit = vyane(root)
        .env("PATH", &bin)
        .env("VYANE_ROUTING_POLICY", &policy)
        .arg("--config")
        .arg(&config)
        .args([
            "dispatch",
            "--provider",
            "sample",
            "--allow-explicit-harness",
            "--sandbox",
            "write",
            "synthetic",
        ])
        .output()
        .unwrap();
    assert_exit_2(&implicit, "managed routing denied");
    // No workdir: the adapter fails before launch. The completed error
    // record must still distinguish the original request from observation.
    for managed in [false, true] {
        let mut cmd = vyane(root);
        cmd.env("PATH", &bin)
            .env_remove("VYANE_ROUTING_POLICY")
            .arg("--config")
            .arg(&config)
            .args([
                "dispatch",
                "--profile",
                "alias",
                "--model",
                "sample",
                "--effort",
                "high",
                "--routing-policy",
            ])
            .arg(&policy)
            .args(["--json", "synthetic"]);
        if managed {
            cmd.env("VYANE_ROUTING_POLICY", &policy);
        }
        let result = cmd.output().unwrap();
        if !managed {
            assert_exit_2(&result, "managed routing denied");
            continue;
        }
        assert_eq!(result.status.code(), Some(1));
        let body: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(body["record"]["target"]["model"], "sample-high");
        assert_eq!(body["record"]["attempts"].as_array().unwrap().len(), 1);
        assert_eq!(
            body["routing"],
            json!({
                "requested_model":"sample", "requested_effort":"high",
                "actual_model":null, "actual_effort":null
            })
        );
    }
    for args in [
        vec!["--model", "sample-high"],
        vec!["--model", "sample", "--effort", "high"],
        vec![
            "--model",
            "sample-high",
            "--effort",
            "high",
            "--routing-policy",
            policy.to_str().unwrap(),
        ],
        vec!["--model", "small-high", "--task-class", "light"],
    ] {
        let result = run(&args);
        let (_, stderr) = output_text(&result);
        assert!(stderr.contains("exceeds profile max_sandbox"), "{stderr}");
    }
    for args in [
        vec!["--model", "sample"],
        vec!["--model", "sample-high", "--effort", "medium"],
        vec!["--model", "sample-high-high"],
        vec!["--model", "sample-high", "--effort", "private-sentinel"],
        vec!["--model", "sample-high", "--model", "private-sentinel"],
        vec![
            "--model",
            "small-high",
            "--task-class",
            "light",
            "--task-class",
            "general",
        ],
        vec!["--model", "private-sentinel-high"],
        vec!["--model", "small-high"],
        vec![
            "--model",
            "small-high",
            "--task-class",
            "light",
            "--label",
            "role=reviewer",
        ],
        vec![
            "--model",
            "small-high",
            "--task-class",
            "light",
            "--label",
            "job.critical=true",
            "--label",
            "job.critical=false",
        ],
        vec![
            "--model",
            "sample-high",
            "--allow-explicit-harness",
            "--harness",
            "opencode",
        ],
        vec![
            "--model",
            "sample-high",
            "--routing-policy",
            "private-sentinel",
        ],
        vec!["--model", "sample-high", "--detach"],
    ] {
        denied(&args);
    }
    assert!(!marker.exists());
}
