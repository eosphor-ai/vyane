//! End-to-end acceptance tests for `vyane sandbox agy {status,doctor,login,reap,uninstall}`.

#![allow(clippy::unwrap_used)]

use crate::common;
use common::CommandEnvExt as _;

use std::fs;
use std::path::Path;
use std::time::Duration;

use assert_cmd::Command;
use serde_json::Value;

fn vyane_cmd(home: &Path, ac_root: &Path, test_profile: Option<&str>) -> Command {
    let mut command = Command::cargo_bin("vyane").expect("vyane binary");
    command
        .env_clear()
        .preserve_llvm_profile_file()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("appdata-roaming"))
        .env("LOCALAPPDATA", home.join("appdata-local"))
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("VYANE_DATA_DIR", home.join("vyane-data"))
        .env(vyane_win_sandbox::ROOT_ENV, ac_root)
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("COLUMNS", "80")
        .env("LC_ALL", "C")
        .current_dir(home)
        .timeout(Duration::from_secs(25));
    for key in [
        "SystemRoot",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "OS",
    ] {
        if let Some(val) = std::env::var_os(key) {
            command.env(key, val);
        }
    }
    if let Some(profile) = test_profile {
        command.env(vyane_win_sandbox::TEST_PROFILE_ENV, profile);
    }
    command
}

#[cfg(not(windows))]
#[test]
fn non_windows_sandbox_agy_subcommands_fail_closed_without_writing() {
    let temp = common::private_tempdir();
    let home = temp.path().join("home");
    let ac_root = temp.path().join("ac-root");
    fs::create_dir_all(&home).unwrap();

    for sub in ["status", "doctor", "reap", "uninstall"] {
        let out = vyane_cmd(&home, &ac_root, None)
            .args(["sandbox", "agy", sub, "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{sub} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["schema"], "vyane-sandbox-agy.v1");
        assert_eq!(doc["command"], sub);
        assert_eq!(doc["supported_platform"], false);
        assert_eq!(doc["status"], "unsupported_platform");
        assert!(!ac_root.exists());
    }
}

#[cfg(windows)]
mod windows {
    use std::path::PathBuf;
    use std::process::Output;

    use super::*;

    const FAKE_LOGIN_AGY_SOURCE: &str = r#"
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let home = PathBuf::from(env::var_os("HOME").expect("sandbox HOME"));
    assert_eq!(env::var("NO_PROXY").as_deref(), Ok("*"));
    fs::write(home.join("authstore.enc"), b"CANARY_NEVER_PRINT_TOKEN_BODY")
        .expect("write synthetic authstore");
}
"#;

    struct CliSandboxFixture {
        temp: tempfile::TempDir,
        home: PathBuf,
        ac_root: PathBuf,
        profile: String,
        fake_agy: PathBuf,
    }

    impl CliSandboxFixture {
        fn new() -> Self {
            let temp = common::private_tempdir();
            let home = temp.path().join("home");
            let ac_root = temp.path().join("ac-root");
            let bin_dir = temp.path().join("bin");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&bin_dir).unwrap();

            let profile = format!("vyane.agy.test.{}", uuid::Uuid::now_v7());
            let src = temp.path().join("fake_login_agy.rs");
            fs::write(&src, FAKE_LOGIN_AGY_SOURCE).unwrap();
            let fake_agy = bin_dir.join("agy.exe");
            let mut compiler = std::process::Command::new(
                std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()),
            );
            compiler
                .arg(&src)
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
                "rustc failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            Self {
                temp,
                home,
                ac_root,
                profile,
                fake_agy,
            }
        }

        fn run(&self, args: &[&str]) -> Output {
            vyane_cmd(&self.home, &self.ac_root, Some(&self.profile))
                .args(args)
                .output()
                .unwrap()
        }
    }

    impl Drop for CliSandboxFixture {
        fn drop(&mut self) {
            let _ = vyane_win_sandbox::uninstall_with_profile(&self.ac_root, &self.profile);
            let _ = fs::remove_dir_all(self.temp.path());
        }
    }

    fn parse_json(out: &Output, expected_code: i32) -> Value {
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("CANARY_NEVER_PRINT_TOKEN_BODY"),
            "token body leaked to stdout"
        );
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("CANARY_NEVER_PRINT_TOKEN_BODY"),
            "token body leaked to stderr"
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    #[test]
    fn sandbox_agy_lifecycle_read_only_probes_login_reap_and_safe_uninstall() {
        let fx = CliSandboxFixture::new();
        let root_str = fx.ac_root.to_str().unwrap();
        let bin_str = fx.fake_agy.to_str().unwrap();

        // 1. Uninitialized status and doctor are 100% read-only (zero files or profile created).
        let status_uninit = parse_json(
            &fx.run(&["sandbox", "agy", "status", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(status_uninit["schema"], "vyane-sandbox-agy.v1");
        assert_eq!(status_uninit["command"], "status");
        assert_eq!(status_uninit["available"], false);
        assert_eq!(status_uninit["registered"], false);
        assert_eq!(status_uninit["initialized"], false);
        assert!(!fx.ac_root.exists());

        let doctor_uninit = parse_json(
            &fx.run(&["sandbox", "agy", "doctor", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(doctor_uninit["command"], "doctor");
        assert_eq!(doctor_uninit["available"], false);
        assert_eq!(doctor_uninit["sddl_valid"], false);
        assert_eq!(doctor_uninit["orphan_workdirs"], 0);
        assert_eq!(doctor_uninit["token_leak_hits"], 0);
        assert!(!fx.ac_root.exists());
        assert!(
            !vyane_win_sandbox::status_with_profile(&fx.ac_root, &fx.profile)
                .unwrap()
                .registered
        );

        // 2. CLI refuses arbitrary external `--profile` flag and invalid test profile env.
        let bad_flag = fx.run(&["sandbox", "agy", "uninstall", "--profile", "vyane.agy"]);
        assert_eq!(bad_flag.status.code(), Some(2));

        let bad_env = vyane_cmd(&fx.home, &fx.ac_root, Some("Microsoft.Forbidden"))
            .args(["sandbox", "agy", "status", "--json"])
            .output()
            .unwrap();
        assert_eq!(bad_env.status.code(), Some(2));

        // 3. Explicit login initializes the sandbox root, registers the throwaway profile,
        //    and persists synthetic login state inside `home/`.
        let login_doc = parse_json(
            &fx.run(&[
                "sandbox", "agy", "login", "--root", root_str, "--bin", bin_str, "--json",
            ]),
            0,
        );
        assert_eq!(login_doc["command"], "login");
        assert_eq!(login_doc["available"], true);
        assert_eq!(login_doc["registered"], true);
        assert_eq!(login_doc["initialized"], true);
        assert_eq!(login_doc["login_store_present"], true);
        assert_eq!(login_doc["backup_exclusions"], true);

        // 4. Post-login status and doctor report healthy state without reading credential contents.
        let doctor_ready = parse_json(
            &fx.run(&["sandbox", "agy", "doctor", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(doctor_ready["available"], true);
        assert_eq!(doctor_ready["sddl_valid"], true);
        assert_eq!(doctor_ready["backup_exclusions"], true);
        assert_eq!(doctor_ready["login_store_present"], true);
        assert_eq!(doctor_ready["orphan_workdirs"], 0);
        assert_eq!(doctor_ready["token_leak_hits"], 0);

        // 5. Stale workdir is reported by read-only doctor without removal, then cleaned by reap.
        let stale_dir = fx
            .ac_root
            .join("work")
            .join(uuid::Uuid::now_v7().to_string());
        fs::create_dir(&stale_dir).unwrap();
        fs::write(stale_dir.join("leftover.txt"), b"stale").unwrap();

        let doctor_stale = parse_json(
            &fx.run(&["sandbox", "agy", "doctor", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(doctor_stale["orphan_workdirs"], 1);
        assert!(stale_dir.exists(), "doctor must never mutate work/");

        let reap_doc = parse_json(
            &fx.run(&["sandbox", "agy", "reap", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(reap_doc["command"], "reap");
        assert_eq!(reap_doc["reaped_workdirs"], 1);
        assert!(!stale_dir.exists());

        // 6. Uninstall refuses unmarked plain directories, forged-marker directories lacking
        //    the 4-principal protected DACL, and missing/mistyped `--root` when the profile is
        //    still registered, without deleting user files or unregistering the active profile.
        let plain_dir = fx.temp.path().join("plain-folder");
        fs::create_dir_all(&plain_dir).unwrap();
        fs::write(plain_dir.join("notes.txt"), b"do-not-delete").unwrap();
        let unmarked = fx.run(&[
            "sandbox",
            "agy",
            "uninstall",
            "--root",
            plain_dir.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(unmarked.status.code(), Some(1));
        assert_eq!(
            fs::read(plain_dir.join("notes.txt")).unwrap(),
            b"do-not-delete"
        );

        let forged_dir = fx.temp.path().join("forged-folder");
        fs::create_dir_all(&forged_dir).unwrap();
        fs::write(forged_dir.join(".vyane-agy-appcontainer"), b"vyane\n").unwrap();
        fs::write(forged_dir.join("notes.txt"), b"do-not-delete").unwrap();
        let forged_doc = parse_json(
            &fx.run(&[
                "sandbox",
                "agy",
                "uninstall",
                "--root",
                forged_dir.to_str().unwrap(),
                "--json",
            ]),
            1,
        );
        assert_eq!(forged_doc["status"], "error");
        assert_eq!(forged_doc["registered"], true);
        assert_eq!(
            fs::read(forged_dir.join("notes.txt")).unwrap(),
            b"do-not-delete"
        );

        let typo_root = fx.temp.path().join("typo-missing-root");
        let typo_doc = parse_json(
            &fx.run(&[
                "sandbox",
                "agy",
                "uninstall",
                "--root",
                typo_root.to_str().unwrap(),
                "--json",
            ]),
            1,
        );
        assert_eq!(typo_doc["status"], "error");
        assert_eq!(typo_doc["registered"], true);
        assert_eq!(typo_doc["root_exists"], false);
        assert_eq!(typo_doc["profile_deleted"], false);
        assert!(
            vyane_win_sandbox::status_with_profile(&fx.ac_root, &fx.profile)
                .unwrap()
                .registered
        );

        // 7. Uninstall removes the marked sandbox root and unregisters the profile, and is idempotent.
        let uninstall_doc = parse_json(
            &fx.run(&["sandbox", "agy", "uninstall", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(uninstall_doc["command"], "uninstall");
        assert_eq!(uninstall_doc["profile_deleted"], true);
        assert_eq!(uninstall_doc["root_removed"], true);
        assert_eq!(uninstall_doc["registered"], false);
        assert_eq!(uninstall_doc["root_exists"], false);
        assert!(!fx.ac_root.exists());
        assert!(
            !vyane_win_sandbox::status_with_profile(&fx.ac_root, &fx.profile)
                .unwrap()
                .registered
        );

        let uninstall_again = parse_json(
            &fx.run(&["sandbox", "agy", "uninstall", "--root", root_str, "--json"]),
            0,
        );
        assert_eq!(uninstall_again["profile_deleted"], false);
        assert_eq!(uninstall_again["root_removed"], false);
    }
}
