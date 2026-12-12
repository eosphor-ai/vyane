//! Standalone, std-only fake coding CLI for lifecycle start-gate tests.
//!
//! This file belongs to no package. `gated_cli_build.rs` compiles it with the
//! installed `rustc` into a test's private directory. The executable takes
//! its instructions from a `mode` file next to itself and publishes evidence
//! there, so it needs no inherited environment:
//!
//! - every leader run first creates `ran` (the side effect a start gate must
//!   prevent) and publishes `leader.pid`;
//! - mode `answer` prints one Claude-style terminal result and exits 0;
//! - mode `tree` starts a copy of itself as a grandchild, publishes
//!   `grandchild.pid`, and then waits forever.
//!
//! Pid files are written to a temporary name and renamed, so a reader never
//! sees a partial pid.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

const GRANDCHILD_ARG: &str = "--gated-cli-grandchild";

fn publish(directory: &Path, name: &str, contents: &str) {
    let temporary = directory.join(format!("{name}.tmp"));
    std::fs::write(&temporary, contents).expect("write temporary evidence");
    std::fs::rename(&temporary, directory.join(name)).expect("publish evidence");
}

fn wait_forever() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn main() {
    let executable = std::env::current_exe().expect("own executable path");
    let directory = executable.parent().expect("fixture directory");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(GRANDCHILD_ARG) {
        wait_forever();
    }

    std::fs::write(directory.join("ran"), std::process::id().to_string()).expect("ran marker");
    publish(directory, "leader.pid", &std::process::id().to_string());
    let mode = std::fs::read_to_string(directory.join("mode")).expect("fixture mode");
    match mode.trim() {
        "answer" => {
            let mut prompt = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut prompt);
            let mut stdout = std::io::stdout().lock();
            writeln!(
                stdout,
                "{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"gated final\",\"session_id\":\"gated-session\",\"usage\":{{\"input_tokens\":2,\"output_tokens\":3}}}}"
            )
            .expect("terminal result");
        }
        "tree" => {
            let grandchild = Command::new(&executable)
                .arg(GRANDCHILD_ARG)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn grandchild");
            publish(directory, "grandchild.pid", &grandchild.id().to_string());
            wait_forever();
        }
        other => panic!("unknown fixture mode {other:?}"),
    }
}
