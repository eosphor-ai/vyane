include!("src/version_format.rs");

use std::process::Command;

fn main() {
    let package = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let describe = git_describe();
    let version = display_version(&package, describe.as_deref());
    println!("cargo:rustc-env=VYANE_CLI_VERSION={version}");
    if let Some(head) = git_path("HEAD") {
        println!("cargo:rerun-if-changed={head}");
    }
    delay_load_shell_dlls();
}

/// Load the shell DLLs on first use instead of at process start (MSVC).
///
/// They are imported only to resolve known folders (the user config and data
/// directories). Loading `shell32.dll` and `combase.dll` eagerly costs every
/// process a few milliseconds before `main`, including invocations that never
/// look up a known folder, such as `--version`, `--help`, or any command run
/// with `--config` and `VYANE_DATA_DIR`. Both are KnownDLLs, so a delayed load
/// still resolves only to the system copies.
fn delay_load_shell_dlls() {
    let windows = std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    if !(windows && msvc) {
        return;
    }
    for dll in ["shell32.dll", "combase.dll"] {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
    }
    println!("cargo:rustc-link-arg-bins=delayimp.lib");
}

fn git_describe() -> Option<String> {
    let output = Command::new("git")
        .args(["describe", "--tags", "--dirty", "--match", "v[0-9]*"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_control) || text.contains(' ') {
        return None;
    }
    Some(text.to_string())
}

fn git_path(name: &str) -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--git-path", name])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return None;
    }
    Some(text.to_string())
}
